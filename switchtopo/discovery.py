"""Topology discovery: starting at the seed switches, through the network via CDP/LLDP.

Process
  1. Poll the seed IPs, remember neighbours (CDP + LLDP) with capability 'Switch'
  2. Poll neighbours (in parallel, via a work queue) until nothing new appears
  3. De-duplicate links, combine port-channel members into one logical link
  4. Detect default gateways as firewall/gateway via ARP + MAC address table + OUI
Result: dict (saved as data/topology.json)
"""
import collections
import datetime
import fnmatch
import ipaddress
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import parsers as P
from . import oui
from . import nxos
from .ifnames import short
from .endpoints import UCS_FI_RX
from .analysis import routing_neighbors
from . import scope as _scope
from . import routing
from . import hardware
from .collector import (ACCESS, COMMANDS, MST_COMMAND, WLC_AP_COMMAND, DemoSession, Jumphost, SSHSession,
                        SessionError, driver_for, probe_ssh)

log = logging.getLogger(__name__)


# ---------------------------------------------------------------- helpers
def _in_scope(ip, scope):
    """Networks, ranges, single addresses and '!' exclusions – see scope.py."""
    return _scope.contains(ip, scope)


def max_hops(inv):
    """Hop limit from the inventory: None = no limit (empty, 0 not allowed)."""
    v = inv.get("max_depth")
    if v in (None, "", "none"):
        return None
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return None


def _cred_for(ip, inv, passwords):
    creds = inv.get("credentials") or []
    chosen = None
    for c in creds:
        subnets = c.get("subnets") or []
        if subnets and _in_scope(ip, subnets):
            chosen = c
            break
    if chosen is None:
        chosen = next((c for c in creds if not c.get("subnets")), creds[0] if creds else {})
    name = chosen.get("name", "default")
    return dict(username=chosen.get("username", ""), password=passwords.get(name, ""),
                secret=passwords.get(name + ":enable") or None)


def skip_patterns(v):
    """'Do not log in to': host name patterns (* and ?), from a list or a text with commas / spaces / lines."""
    if isinstance(v, str):
        v = re.split(r"[\s,;]+", v)
    return [str(x).strip().lower() for x in (v or []) if str(x).strip()]


def name_excluded(host, patterns):
    """True if the host name (with or without domain) matches one of the patterns (case-insensitive)."""
    if not host or not patterns:
        return False
    h = str(host).lower()
    names = {h, P.strip_domain(h).lower()}
    return any(fnmatch.fnmatchcase(x, p) for x in names for p in patterns)


def _classify_neighbor(n):
    caps = " ".join(n.get("capabilities") or [])
    plat = (n.get("platform") or "") + " " + (n.get("description") or "")
    if oui.FIREWALL_DESCR.search(plat):
        return "firewall"
    if "Trans-Bridge" in caps or "WLAN" in caps or P.AP_RX.search(plat) or re.search(r"\bAP\d", plat):
        return "ap"
    if "Phone" in caps or "Telephone" in caps:
        return "phone"
    if UCS_FI_RX.search(plat):       # UCS fabric interconnect: no switch CLI, not polled
        return "ucs"
    if P.is_c9800(plat):             # Catalyst 9800 wireless controller: polled for its uplinks and HA state
        return "wlc"
    if "Switch" in caps:
        return "switch"
    if "Router" in caps:
        return "router"
    return "unknown"


def _stack_info(raw):
    """Stack (StackWise) or StackWise Virtual from the raw outputs; None for a standalone device."""
    members = P.parse_show_switch(raw.get("switch", ""))
    vm = P.parse_version_members(raw.get("version", ""))
    svl = P.parse_stackwise_virtual(raw.get("svl", ""))
    if not svl["enabled"] and len(members) < 2 and len(vm) < 2:
        return None
    by = {m["num"]: dict(m) for m in members}
    for num, v in vm.items():
        by.setdefault(num, {"num": num, "role": "?", "state": "?", "priority": None})
        by[num].update({k: v[k] for k in ("model", "version", "serial", "ports") if k in v})
    return {
        "type": "svl" if svl["enabled"] else "stack",
        "members": [by[k] for k in sorted(by)],
        "ports": P.parse_stack_ports(raw.get("stack_ports", "")),
        "svl": svl if svl["enabled"] else None,
        "dad": P.parse_svl_dad(raw.get("svl_dad", "")) if svl["enabled"] else [],
    }


IP_PREFIX_ALL = "show ip interface | include line protocol|Internet address"
_CMD_NAMES = {"hw_env": "show environment (all)", "hw_mem": "show processes memory | include Processor Pool",
              "hw_crash": "dir crashinfo: (NX-OS: show cores)",
              "ip_prefix_all": "show ip interface | include … (all prefixes, routing switches)",
              "ip_protocols": "show ip protocols", "features": "show feature (NX-OS)",
              "ip_detail": "show ip interface vrf all (NX-OS)", "vpc": "show vpc brief (NX-OS)",
              "ip_prefix": "show ip interface … | include Internet address",
              "ip_protocols_vrf": "show ip protocols vrf … (per VRF with interfaces)",
              "eigrp_int_vrf": "show ip eigrp vrf … interfaces", "eigrp_nbr_vrf": "show ip eigrp vrf … neighbors",
              "bgp_vrf": "show ip bgp vpnv4 vrf … summary",
              "route_summary": "show ip route summary (per VRF)", "vrfs": "show vrf",
              "rib": "show ip route (per VRF)", "ospf_proc": "show ip ospf vrf all (NX-OS)",
              "ospf_ext": "show ip ospf database external", "routing_table": "routing tables (scan option)",
              "static": "show ip static route (per VRF) / NX-OS show ip route static vrf all",
              "static_cfg": "show ip static-route vrf all (NX-OS)"}


def _mac_exclude(d):
    """IOS regex for '| exclude': ports with CDP/LLDP neighbours (except APs and the device itself) and port-channels.
    Grouped by prefix, e.g. '_(Te1/0/(1|2|10)|Po.*)_'. None if there is nothing to exclude
    or the expression would become too long."""
    from .ifnames import short
    own = d["hostname"].lower()
    ports = set()
    for n in d["cdp"] + d["lldp"]:
        if _classify_neighbor(n) == "ap" or (n.get("hostname") or "").lower() == own or not n.get("local_if"):
            continue
        ports.add(short(n["local_if"]))
    groups = {}
    for p in ports:
        m = re.match(r"^([A-Za-z]+(?:\d+/)*)(\d+)$", p)
        if not m or m.group(1).startswith("Po"):
            continue
        groups.setdefault(m.group(1), set()).add(int(m.group(2)))
    alts = [f"{pre}({'|'.join(str(x) for x in sorted(nums))})" if len(nums) > 1 else f"{pre}{min(nums)}"
            for pre, nums in sorted(groups.items())]
    # no square brackets: some IOS-XE releases take '[' in a filter as the start of a multi-line input and wait
    # for ']' (prompt 'Until "]">') – the session hangs. '_' = blank, start or end of the line.
    rx = "_(" + "|".join(alts + ["Po.*"]) + ")_"
    return rx if len(rx) <= 230 else None


class DuplicateDevice(Exception):
    """The device is already being polled via another path (or is an AP) – abort polling."""

    def __init__(self, hostname, ap=None):
        super().__init__(hostname)
        self.hostname, self.ap = hostname, ap


class HostMismatch(Exception):
    """Login via a guessed IP (e.g. the default gateway) reached a different device than expected."""

    def __init__(self, hostname, expected):
        super().__init__(hostname)
        self.hostname, self.expected = hostname, expected


class NotCisco(Exception):
    """A seed answered 'show version' like a device of another vendor: not polled (YANT polls Cisco only)."""

    def __init__(self, vendor, hostname=None):
        super().__init__(vendor)
        self.vendor, self.hostname = vendor, hostname


class ScanCancelled(Exception):
    """The user cancelled the scan: nothing is saved, the previous data stays."""


class ScanAborted(RuntimeError):
    """YANT stopped the scan itself (login test failed, too many wrong logins): nothing is saved."""


AUTH_FAIL_LIMIT = 3     # logins in a row rejected with wrong credentials (per user name) -> stop the scan
# ... once the user name has logged in successfully in this scan, the password is known to be right: a rejection then
# usually means "this device does not know the account" (another team's switch, local accounts) and does not count
# as a wrong password in the directory. Only a much longer series stops the scan then.
AUTH_FAIL_LIMIT_KNOWN = 15


def _alive(sess):
    f = getattr(sess, "alive", None)
    try:
        return f() if f else True
    except Exception:
        return False


def _quiet_exit(sess):
    if sess is None:
        return
    try:
        sess.__exit__(None, None, None)
    except Exception:
        pass


class _Lease:
    """Context manager for a kept-open session (see Discovery.session)."""

    def __init__(self, disc, ip, host):
        self.disc, self.ip, self.host = disc, ip, host

    def __enter__(self):
        return self.disc._acquire(self.ip, self.host)

    def __exit__(self, et, e, tb):
        # an error inside the block (duplicate, hostname mismatch, …): close, do not reuse
        self.disc._release(self.ip, failed=et is not None)
        return False


class Discovery:
    def __init__(self, inv, passwords=None, demo_dir=None, raw_dir=None, progress=None, workers=8, previous=None,
                 data_dir=None, log_dir=None):
        self.inv = inv
        # Netmiko session log per device (scan / re-scan only; never for config backups); 'session_logs: false' = off
        self.log_dir = log_dir if str(inv.get("session_logs", True)).lower() not in ("false", "0", "no", "off") \
            else None
        self.passwords = passwords or {}
        self.demo_dir = demo_dir
        self.raw_dir = raw_dir
        self.progress = progress or (lambda msg: log.info(msg))
        self.workers = int(inv.get("workers") or workers)
        self.ap_logins = {}
        self.timing = None
        # live progress for the UI: phase, devices submitted/finished/failed, what each session is doing right now
        self.stat = {"phase": "Starting", "submitted": 0, "finished": 0, "failed": 0, "active": {}}
        # lookups on all switches (gateway ARP/MAC etc.): "hostname|command" -> parsed result. Saved with the raw
        # data, so a re-scan of single devices does not have to log in to every other switch again
        self.lookups, self._lookups_prev = {}, {}
        # quick scan: start all known switches of the last scan at once, reuse static data
        self.previous = previous if previous and previous.get("nodes") else None
        self._prev = {str(n["id"]).lower(): n for n in (self.previous or {}).get("nodes", []) if n.get("managed")}
        self._lock = threading.Lock()
        self.devices = {}      # ip -> collected data
        self.errors = []
        self.not_cisco = []      # devices that are no Cisco device: [{ip, vendor, host, seed}]
        self._expect_host = {}  # IP -> expected hostname (login via the gateway IP of a neighbour)
        self._gw_tried = set()  # hostnames already tried via a gateway IP
        self._gw_retry = []     # [(hostname, gateway IP, depth)] for the next polling round
        self.gw_notes = []
        # platform/description per hostname or IP (from CDP/LLDP or the last scan) -> Netmiko driver
        self._hints = {}
        for n in self._prev.values():
            h = f"{n.get('platform') or ''} {'NX-OS' if n.get('os') == 'nxos' else ''}"
            self._hints[str(n["id"]).lower()] = h
            if n.get("ip"):
                self._hints[n["ip"]] = h
        # optional jumphost: all SSH sessions run through it (not in demo mode)
        self.jump = None if demo_dir else Jumphost.from_inventory(inv, self.passwords, data_dir)
        # open SSH sessions during a scan: one per device, reused for the lookups after the crawl
        # (gateway MAC, routing neighbours, routing tables) – no second login per switch
        self._keep = False
        self._open = {}                      # ip -> {"lock", "s", "used"}
        self._open_lock = threading.Lock()
        self.logins = 0
        # cancel / skip from the UI: checked before every command (a running command or login is not interrupted)
        self.cancelled = threading.Event()
        self._skip = set()          # IPs of devices the user skipped
        # protection against an account lockout: wrong credentials on several devices in a row stop the scan
        lim = inv.get("auth_fail_limit", AUTH_FAIL_LIMIT)
        self.auth_limit = int(lim) if str(lim).strip().isdigit() else AUTH_FAIL_LIMIT     # 0 = off
        lim = inv.get("auth_fail_limit_known", AUTH_FAIL_LIMIT_KNOWN)
        self.auth_limit_known = int(lim) if str(lim).strip().isdigit() else AUTH_FAIL_LIMIT_KNOWN   # 0 = off
        lp = str(inv.get("login_protection") or "").lower()     # scan dialog: strict / normal / off
        if lp == "strict":
            self.auth_limit_known = self.auth_limit or AUTH_FAIL_LIMIT
            self.auth_limit = self.auth_limit or AUTH_FAIL_LIMIT
        elif lp == "off":
            self.auth_limit = self.auth_limit_known = 0
        elif lp == "normal":
            self.auth_limit = self.auth_limit or AUTH_FAIL_LIMIT
            self.auth_limit_known = self.auth_limit_known or AUTH_FAIL_LIMIT_KNOWN
        self._auth_fails = {}       # user name -> wrong logins in a row (a successful login resets it)
        self._auth_ok = set()       # user names with at least one successful login in this scan
        self.skip_names = skip_patterns(inv.get("skip_hosts"))   # 'Do not log in to' (host name patterns)
        self._not_polled = {}       # host name (lower, without domain) -> reason (ucs / excluded)
        self.aborted = None         # reason, when YANT stopped the scan itself

    # ------------------------------------------------------------ cancel / skip
    def cancel(self):
        if not self.cancelled.is_set():
            self.cancelled.set()
            self.progress("Cancelling – waiting for the running commands to finish …")

    def skip(self, ip):
        """Stop polling one device (e.g. a hanging login): it ends up as 'not polled – skipped'."""
        with self._open_lock:
            if ip in self._skip:
                return False
            self._skip.add(ip)
        host = (self.stat["active"].get(ip) or {}).get("host") or ip
        self.progress(f"  ⏭ {host} ({ip}): skipping – after the running command")
        return True

    def _check(self, *ips):
        if self.cancelled.is_set():
            raise SessionError("scan cancelled", "cancelled")
        hit = next((ip for ip in ips if ip in self._skip), None)
        if hit:
            raise SessionError(f"{hit}: skipped by hand during the scan", "skipped")

    def _stop_if_cancelled(self):
        if self.aborted:
            raise ScanAborted(self.aborted)
        if self.cancelled.is_set():
            raise ScanCancelled("Scan cancelled")

    def _abort(self, why):
        """Stop the scan (like Cancel, but with a reason that is shown as an error)."""
        with self._open_lock:
            if self.aborted:
                return
            self.aborted = why
        self.progress(f"STOPPED: {why}")
        log.warning("Scan stopped: %s", why)
        self.cancelled.set()

    def _user(self, ip):
        return str(_cred_for(ip, self.inv, self.passwords).get("username") or "")

    def _login_result(self, ip, reason=None):
        """Count wrong logins in a row per user name; at the limit the scan is stopped. Until the user name has
        logged in once, the limit is auth_fail_limit (3); after that auth_fail_limit_known (15), because the
        password is then known to be right. Returns True if the user name already worked in this scan."""
        user = self._user(ip)
        with self._open_lock:
            known = user in self._auth_ok
            if reason != "auth":
                if reason is None:
                    self._auth_fails[user] = 0
                    self._auth_ok.add(user)
                return known
            n = self._auth_fails[user] = self._auth_fails.get(user, 0) + 1
        lim = self.auth_limit_known if known else self.auth_limit
        if lim and n >= lim:
            self._abort(f"{n} logins in a row were rejected with wrong credentials (user '{user}', last: {ip}). "
                        "The scan was stopped so that the account is not locked – check username and password. "
                        "The previous data is unchanged.")
        return known

    def precheck(self, ips):
        """Login test before the scan starts: one login on the first reachable address. Wrong credentials
        (or a wrong enable secret) stop the scan before all switches are tried. With kept sessions the session
        stays open and is used for the polling – no extra login."""
        for ip in list(ips)[:3]:
            if self.cancelled.is_set():
                return
            if not self.demo_dir and self.jump is None and self.inv.get("probe_timeout", 3):
                if probe_ssh(ip, timeout=float(self.inv.get("probe_timeout", 3))):
                    continue           # not reachable: the next seed; the scan reports it as usual
            self.stat["phase"] = "Login test"
            self.progress(f"Login test on {ip} …")
            try:
                if self._keep:
                    self._acquire(ip, None)
                    self._release(ip)
                else:
                    with self._new_session(ip):
                        pass
            except SessionError as e:
                if e.reason in ("auth", "enable"):
                    what = "username / password" if e.reason == "auth" else "the enable secret"
                    self._abort(f"Login test failed on {ip}: {e}. The scan was not started – check {what}. "
                                "The previous data is unchanged.")
                    return
                self.progress(f"  Login test on {ip}: {e} – trying the next address")
                continue
            except Exception as e:     # unexpected: the scan itself will report it
                log.exception("Login test on %s", ip)
                self.progress(f"  Login test on {ip}: {e.__class__.__name__}: {e}")
                return
            self._login_result(ip)
            self.progress(f"  ✓ Login test on {ip} OK (user '{self._user(ip)}')")
            return

    # ------------------------------------------------------------ Sessions
    def driver(self, ip, host=None):
        """Netmiko driver per device: fixed entry in inventory.yaml (devices: device_type) > platform from
        CDP/LLDP or the last scan (Nexus -> cisco_nxos) > cisco_ios. Seeds without a hint start with cisco_ios;
        the command set is chosen from 'show version' anyway (the IOS driver also works on NX-OS)."""
        h = str(host or "").lower()
        override = None
        for e in self.inv.get("devices") or []:
            if e.get("device_type") and (e.get("ip") == ip or (h and str(e.get("hostname") or e.get("name") or "").lower() == h)):
                override = e["device_type"]
        return driver_for(self._hints.get(h) or self._hints.get(ip) or "", override=override)

    def session(self, ip, host=None):
        """Session to one device. During a scan (run) the session stays open and is reused by later
        calls for the same IP; otherwise it is closed after use."""
        if self._keep:
            return _Lease(self, ip, host)
        return self._new_session(ip, host)

    def _new_session(self, ip, host=None):
        c = _cred_for(ip, self.inv, self.passwords)
        if self.demo_dir:
            return DemoSession(ip, self.demo_dir, username=c["username"])
        probe = float(self.inv.get("probe_timeout", 3) or 0)
        return SSHSession(ip, c["username"], c["password"], secret=c["secret"], device_type=self.driver(ip, host),
                          timeout=self.inv.get("timeout", 20), raw_dir=self.raw_dir, jump=self.jump,
                          open_timeout=max(probe * 2, 5) if probe else None, log_dir=self.log_dir)

    def _acquire(self, ip, host):
        with self._open_lock:
            ent = self._open.setdefault(ip, {"lock": threading.Lock(), "s": None, "used": 0.0})
        ent["lock"].acquire()
        try:
            sess = ent["s"]
            if sess is not None and not _alive(sess):
                _quiet_exit(sess)        # closed by the switch (exec-timeout) – log in again
                sess = ent["s"] = None
            if sess is None:
                sess = self._new_session(ip, host)
                sess.__enter__()
                ent["s"] = sess
                with self._open_lock:
                    self.logins += 1
            ent["used"] = time.time()
            return sess
        except BaseException:
            ent["lock"].release()
            raise

    def _release(self, ip, failed=False):
        ent = self._open.get(ip)
        if ent is None:
            return
        if failed or not self._keep:
            _quiet_exit(ent["s"])
            ent["s"] = None
        ent["lock"].release()
        self._trim()

    def _trim(self):
        """Not more than 'max_open_sessions' (default 200) open at once: close the longest unused ones."""
        limit = int(self.inv.get("max_open_sessions") or 200)
        with self._open_lock:
            idle = sorted(((e["used"], ip) for ip, e in self._open.items() if e["s"] is not None), reverse=True)
        for _, ip in idle[limit:]:
            ent = self._open[ip]
            if ent["lock"].acquire(blocking=False):
                try:
                    _quiet_exit(ent["s"])
                    ent["s"] = None
                finally:
                    ent["lock"].release()

    def close_sessions(self):
        self._keep = False
        with self._open_lock:
            ents = list(self._open.values())
            self._open = {}
        for ent in ents:
            with ent["lock"]:
                _quiet_exit(ent["s"])
                ent["s"] = None

    def _ask_all(self, items, cmd, parse):
        """Run a command on several devices in parallel (open sessions) – results in the order of items.
        items: [(ip, device dict)], cmd(d) -> command, parse(text) -> result (None on error)."""
        def one(item):
            ip, d = item
            c = cmd(d)
            key = f"{str(d.get('hostname') or ip).lower()}|{c}"
            if key in self._lookups_prev:          # re-scan: result of the last scan for a device not polled now
                self.lookups[key] = self._lookups_prev[key]
                return self._lookups_prev[key]
            if self.cancelled.is_set():
                return None
            try:
                with self.session(ip, d.get("hostname")) as s:
                    r = parse(s.run(c))
            except SessionError:
                return None
            self.lookups[key] = r
            return r
        if len(items) <= 1:
            return [one(x) for x in items]
        with ThreadPoolExecutor(max_workers=max(1, min(self.workers, len(items)))) as ex:
            return list(ex.map(one, items))

    def close(self):
        self.close_sessions()
        if self.jump is not None:
            self.jump.close()

    # ------------------------------------------------------------ Sammeln
    def collect(self, ip, early=None, host=None):
        """Poll one device. Order: version, CDP/LLDP, ip brief first – then `early(d)` calls the work queue,
        so that the neighbours start right away while the remaining commands run here.
        Commands that cannot return anything on this device are skipped (see _run_conditional).
        The command set (IOS/IOS-XE or NX-OS) follows from 'show version'."""
        t_login = time.time()
        act = self.stat["active"].setdefault(ip, {"host": host or ip, "cmd": "login", "since": t_login})
        with self.session(ip, host) as s:
            timing = {"login": round(time.time() - t_login, 3), "commands": {}, "skipped": []}
            raw = collections.defaultdict(str)
            cmds = COMMANDS

            def run(key, cmd=None):
                self._check(ip)
                t = time.time()
                act.update(cmd=(cmd or cmds[key]).split(" | ")[0], since=t)
                out = s.run(cmd or cmds[key])
                timing["commands"][key] = round(timing["commands"].get(key, 0) + time.time() - t, 3)
                raw[key] = out
                return out

            run("version")
            d = {"ip": ip, "timing": timing}
            d["version"] = P.parse_show_version(raw["version"])
            if d["version"].get("hostname"):
                act["host"] = d["version"]["hostname"]
            d["os"] = "nxos" if d["version"].get("os") == "nxos" else "ios"
            d["driver"] = getattr(s, "device_type", None) or self.driver(ip, host)
            if d["os"] == "nxos":
                cmds = nxos.COMMANDS
            for k in ("cdp", "lldp", "ip_brief"):
                run(k)
            d["hostname"] = d["version"].get("hostname") or s.prompt_hostname() or ip
            ven = P.version_vendor(raw["version"], raw["cdp"])   # another vendor: stop here (Cisco only)
            if ven not in (None, "cisco"):
                raise NotCisco(ven, d["hostname"])
            d["cdp"] = P.parse_cdp_neighbors_detail(raw["cdp"])
            d["lldp"] = P.parse_lldp_neighbors_detail(raw["lldp"])
            lt = (raw["lldp"] or "").strip()      # 'LLDP is not enabled' / NX-OS without 'feature lldp' – not a timeout
            d["lldp_off"] = bool(lt) and not lt.startswith("% Error:") and P.is_error(lt)
            ips = nxos.parse_ip_brief(raw["ip_brief"]) if d["os"] == "nxos" else P.parse_ip_int_brief(raw["ip_brief"])
            d["interfaces_ip"] = ips
            if early:
                early(d)   # queue neighbours; raises DuplicateDevice if the device is already being polled
            prev = self._quick_prev(d, raw)
            timing["quick"] = prev is not None
            if d["os"] == "nxos":
                # Nexus: own command set, always fully polled (few devices, outputs differ from IOS)
                timing["quick"] = False
                nxos.collect(self, s, d, raw, run, timing)
                self._collect_arp(d, run)
                routing.collect(self, d, raw, run, timing, prev)
                with self._lock:
                    self._hints[ip] = f"{d['version'].get('model') or ''} NX-OS"
                timing["total"] = round(time.time() - t_login, 3)
                d.pop("_prev", None)
                return d

            for k in ("etherchannel", "stp_summary", "stp_log", "errdisable", "cpu", "vtp", "switch", "interfaces",
                      "int_status", "trunk", "int_errors", "clock", "inconsistent", "ipv6_brief"):
                run(k)
            d["ipv6"] = P.parse_ipv6_brief(raw["ipv6_brief"])
            if P.is_error(raw["clock"]):      # very old IOS without 'show clock detail'
                run("clock", "show clock")
            # the VLAN list rarely changes: reuse it in a quick scan as long as the VTP revision and the number of
            # VLANs are unchanged. The gateways are always read: the default route can change without any VLAN
            run("default_gw")
            run("default_route")
            vtp_now = P.parse_vtp_status(raw["vtp"])
            pv = (prev or {}).get("vtp") or {}
            if prev is not None and prev.get("vlans") is not None and \
                    all(vtp_now.get(k) == pv.get(k) for k in ("revision", "vlan_count", "last_modified_at")):
                timing["skipped"].append("vlan_brief")
            else:
                run("vlan_brief")
            # MAC address table without uplinks: only ports without a known neighbour (and AP ports) are evaluated.
            # On cores this is most of the entries. If the switch rejects the filter: unfiltered.
            flt = _mac_exclude(d)
            if flt:
                out = run("mac_table", f"{COMMANDS['mac_table']} | exclude {flt}")
                if P.is_error(out):
                    run("mac_table")
            else:
                run("mac_table")
            summ = P.parse_stp_summary(raw["stp_summary"])
            mode = summ.get("mode", "unknown")
            mst_cfg = None
            if mode == "mst":
                inst = P.parse_stp_mst_detail(run("stp_detail", MST_COMMAND))
                mst_cfg = P.parse_mst_configuration(run("mst_config", "show spanning-tree mst configuration"))
            else:
                inst = P.parse_stp_detail(run("stp_detail"))
            self._run_conditional(d, raw, run, timing)
            wlc = None
            if d["version"].get("kind") == "wlc":
                # C9800: HA SSO pair (chassis, redundancy state, serial numbers) and its APs
                wlc_ha = P.wlc_ha(P.parse_show_chassis(run("wlc_chassis", "show chassis")),
                                  P.parse_redundancy(run("wlc_redundancy", "show redundancy")),
                                  P.parse_inventory_chassis(run("wlc_inventory", "show inventory")))
                aps = P.parse_ap_summary(run("wlc_aps", WLC_AP_COMMAND))
                wlc = {"ha": wlc_ha, "aps": aps}

            d["po"] = P.parse_etherchannel_summary(raw["etherchannel"])
            d["stp"] = {"mode": mode, "summary": summ, "instances": {str(k): v for k, v in inst.items()},
                        "mst_config": mst_cfg}
            d["stp_log"] = P.parse_stp_log(raw["stp_log"])
            d["vtp"] = P.parse_vtp_status(raw["vtp"])
            d["vlans"] = P.parse_vlan_brief(raw["vlan_brief"]) if "vlan_brief" in raw else prev["vlans"]
            d["macs"] = P.mac_by_port(P.parse_mac_table(raw["mac_table"]))
            d["int_status"] = P.parse_interfaces_status(raw["int_status"])
            d["trunks"] = P.parse_interfaces_trunk(raw["trunk"])
            d["int_errors"] = P.parse_counters_errors(raw["int_errors"])
            d["errdisabled"] = P.parse_errdisabled(raw["errdisable"])
            d["stack"] = _stack_info(raw)
            if wlc is not None:
                d["wlc"] = {"aps": len(wlc["aps"]), "ap_list": wlc["aps"],
                            "ha": (wlc["ha"] or {}).get("ha")}
                if wlc["ha"]:
                    d["stack"] = wlc["ha"]
            allif = P.parse_show_interfaces(raw["interfaces"])
            d["ifstats"] = {k: v for k, v in allif.items()
                            if not k.startswith(("Vlan", "Loopback", "Null", "Tunnel", "AppGigabit"))}
            d["own_macs"] = sorted({v["mac"] for v in allif.values() if v.get("mac")})
            clk = P.parse_show_clock(raw["clock"])
            d["clock"] = clk.isoformat() if clk else None
            d["ntp"] = P.parse_clock_detail(raw["clock"])
            d["inconsistent"] = P.parse_inconsistent_ports(raw["inconsistent"])
            d["fhrp"] = P.parse_standby_brief(raw["hsrp"]) + P.parse_vrrp_brief(raw["vrrp"]) + \
                P.parse_glbp_brief(raw["glbp"])
            det = d.pop("_reuse_hsrp", None) or P.parse_standby_detail(raw["hsrp_detail"])
            for e in d["fhrp"]:
                if e["proto"] == "HSRP":
                    e.update(det.get(f"{e['interface']}|{e['group']}", {}))
            d["cpu"] = P.parse_cpu(raw["cpu"])
            hardware.collect(d, run)        # power supplies, fans, temperature, memory, crash files
            d["poe"] = P.parse_power_inline(raw["poe"])
            d["routing"] = {
                "ospf_int": P.parse_ospf_interface_brief(raw["ospf_int"]),
                "ospf_nbr": P.parse_ospf_neighbors(raw["ospf_nbr"]),
                "eigrp_int": P.parse_eigrp_interfaces(raw["eigrp_int"]),
                "eigrp_nbr": P.parse_eigrp_neighbors(raw["eigrp_nbr"]),
                "bgp": P.parse_bgp_summary(raw["bgp"]),
                "isis_nbr": P.parse_isis_neighbors(raw["isis_nbr"]),
            }
            for k, v in d.pop("_reuse_routing", {}).items():
                d["routing"][k] = v
            d["gateways"] = []
            gw = P.parse_default_gateway(raw["default_gw"])
            if gw:
                d["gateways"].append(gw)
            for h in P.parse_default_route(raw["default_route"]):
                if h not in d["gateways"]:
                    d["gateways"].append(h)
            if prev is not None and prev.get("interfaces_ip") == ips and prev.get("mgmt", {}).get("ip") == ip \
                    and "vlan_brief" not in raw:
                # same L3 interfaces as in the last scan: reuse the prefixes
                d["mgmt"] = dict(prev["mgmt"])
                d["interfaces_prefix"] = dict(prev.get("interfaces_prefix") or {})
                timing["skipped"].append("ip_prefix")
                self._collect_arp(d, run)
                routing.collect(self, d, raw, run, timing, prev)
                timing["total"] = round(time.time() - t_login, 3)
                d.pop("_prev", None)
                return d
            mgmt_if = next((i for i, a in ips.items() if a == ip), None)
            d["mgmt"] = {"interface": mgmt_if, "ip": ip, "prefix": None}
            d["interfaces_prefix"] = {}
            # several L3 interfaces (routing switch): all prefixes – SVIs included – with one command
            allp = {}
            if len([a for a in ips.values() if a]) > 1:
                allp = P.parse_ip_interface_all(run("ip_prefix_all", IP_PREFIX_ALL))
            if allp:
                d["interfaces_prefix"] = {i: allp[i] for i, a in ips.items() if a and i in allp}
                d["mgmt"]["prefix"] = allp.get(mgmt_if)
            else:
                if mgmt_if:
                    pre = P.parse_ip_interface_prefix(run("ip_prefix", f"show ip interface {mgmt_if} | include Internet address"))
                    if pre:
                        d["mgmt"]["prefix"] = pre[1]
                if mgmt_if and d["mgmt"]["prefix"]:
                    d["interfaces_prefix"][mgmt_if] = d["mgmt"]["prefix"]
                for ifn in ips:
                    if ifn == mgmt_if or ifn.startswith(("Vlan", "Loopback", "Tunnel", "Null")):
                        continue
                    pre = P.parse_ip_interface_prefix(run("ip_prefix", f"show ip interface {ifn} | include Internet address"))
                    if pre:
                        d["interfaces_prefix"][ifn] = pre[1]
            self._collect_arp(d, run)
            routing.collect(self, d, raw, run, timing, prev)
            timing["total"] = round(time.time() - t_login, 3)
            d.pop("_prev", None)
            return d

    def _collect_arp(self, d, run):
        """ARP table of a routing device (several IP interfaces): IP <-> MAC for the endpoint search.
        Off with inventory.yaml endpoints: {arp: false}."""
        cfg = self.inv.get("endpoints") or {}
        if str(cfg.get("arp", True)).lower() in ("false", "0", "no", "off"):
            return
        if len([a for a in (d.get("interfaces_ip") or {}).values() if a]) < 2:
            return
        out = run("arp", "show ip arp vrf all" if d.get("os") == "nxos" else "show ip arp")
        own = set(d.get("own_macs") or [])
        d["arp"] = [[a["ip"], a["mac"], a["interface"]] for a in P.parse_arp(out) if a["mac"] not in own]

    def _quick_prev(self, d, raw):
        """Previous state of the same switch for the quick scan – None if there is none or the switch
        has been reloaded or replaced since (then everything is polled)."""
        if not self.previous:
            return None
        if "_prev" in d:
            return d["_prev"]
        p = self._prev.get(d["hostname"].lower())
        v = d["version"]
        if p is not None:
            up_now, up_before = P.uptime_seconds(v.get("uptime")), P.uptime_seconds(p.get("uptime"))
            if (p.get("serial") and v.get("serial") and p["serial"] != v["serial"]) or \
                    (up_now is not None and up_before is not None and up_now + 60 < up_before):
                self.progress(f"  ↻ {d['hostname']}: reload or replacement since the last scan – full polling")
                p = None
        d["_prev"] = p
        return p

    def _run_conditional(self, d, raw, run, timing):
        """Run commands only where they can return something. When in doubt, the command is run."""
        skip = timing["skipped"]
        prev = self._quick_prev(d, raw)   # None for a full scan
        v = d["version"]
        models = [v.get("model")] + [m.get("model") for m in P.parse_version_members(raw["version"]).values()]
        # PoE: only if not all models are certainly without PoE
        if prev is not None and not ((prev.get("poe") or {}).get("ports") or (prev.get("poe") or {}).get("modules")):
            skip.append("poe")       # no PoE on this switch in the last scan
        elif P.maybe_poe(models):
            run("poe")
        else:
            skip.append("poe")
        # stack ports: only with more than one member
        if len(P.parse_show_switch(raw["switch"])) > 1:
            run("stack_ports")
        else:
            skip.append("stack_ports")
        # StackWise Virtual: only Catalyst 9400/9500/9600
        if re.match(r"C9[456]\d\d", v.get("model") or "") or not v.get("model"):
            run("svl")
            if P.parse_stackwise_virtual(raw["svl"])["enabled"]:
                run("svl_dad")
            else:
                skip.append("svl_dad")
        else:
            skip += ["svl", "svl_dad"]
        # Routing: the summary first, then only the active protocols.
        # Quick scan: active protocols and routing interfaces from the last scan, only neighbours are re-read
        if prev is not None and "routing_protos" in prev:
            protos = set(prev["routing_protos"]) if prev["routing_protos"] is not None else None
            d["ip_protocols"] = prev.get("ip_protocols")
            skip.append("ip_protocols")
        else:
            # full 'show ip protocols': protocols plus router ID, ASBR/ABR, redistribution and route-maps
            out = run("ip_protocols", "show ip protocols")
            if P.is_error(out):
                d["ip_protocols"] = None
                protos = P.parse_ip_protocols_summary(run("ip_protocols", "show ip protocols summary"))
            else:
                d["ip_protocols"] = routing.parse_ip_protocols(out)
                protos = {v["proto"] for v in d["ip_protocols"].values()} & {"ospf", "eigrp", "bgp", "isis", "rip"}
        d["routing_protos"] = sorted(protos) if protos is not None else None
        want = {"ospf_int": "ospf", "ospf_nbr": "ospf", "eigrp_int": "eigrp", "eigrp_nbr": "eigrp",
                "bgp": "bgp", "isis_nbr": "isis"}
        d["_reuse_routing"] = {}
        for k, proto in want.items():
            if protos is not None and proto not in protos:
                skip.append(k)
            elif prev is not None and k in ("ospf_int", "eigrp_int") and "routing" in prev:
                d["_reuse_routing"][k] = (prev.get("routing") or {}).get(k)
                skip.append(k)
            else:
                run(k)
        # HSRP/VRRP/GLBP: only with more than one IP interface (otherwise there is no SVI for a gateway)
        if len([a for a in d["interfaces_ip"].values() if a]) > 1:
            hs = P.parse_standby_brief(run("hsrp"))
            phs = {(e["interface"], e["group"]): e for e in (prev or {}).get("fhrp") or [] if e.get("proto") == "HSRP"}
            if hs and prev is not None and {(e["interface"], e["group"]) for e in hs} == set(phs):
                # same HSRP groups as last time: reuse version/timers/authentication
                d["_reuse_hsrp"] = {f"{i}|{g}": {k: e[k] for k in ("version", "hello", "hold", "auth") if k in e}
                                    for (i, g), e in phs.items()}
                skip.append("hsrp_detail")
            elif hs:
                run("hsrp_detail")
            else:
                skip.append("hsrp_detail")
            run("vrrp")           # also with HSRP: one device can run several of them
            run("glbp")
        else:
            skip += ["hsrp", "hsrp_detail", "vrrp", "glbp"]

    def _neighbor_targets(self, d):
        """[(hostname, [all IPs], [management IPs], platform/description)] of the neighbours to be polled."""
        crawl_caps = set(self.inv.get("crawl_capabilities", ["Switch"]))
        nb = d["cdp"] + d["lldp"]
        skip = {x.get("hostname") for x in nb if _classify_neighbor(x) in ("ap", "phone", "firewall")}
        skip |= {ip for x in nb if _classify_neighbor(x) in ("ap", "phone", "firewall") for ip in x.get("ips") or []}
        out = {}
        for n in nb:
            ips = n.get("ips") or ([n["ip"]] if n.get("ip") else [])
            if not ips or n.get("hostname") in skip or any(ip in skip for ip in ips):
                continue
            if not crawl_caps.intersection(n.get("capabilities") or []) and _classify_neighbor(n) != "wlc":
                continue
            if _classify_neighbor(n) in ("ap", "phone", "firewall"):
                continue
            host = n.get("hostname") or ips[0]
            why = "ucs" if _classify_neighbor(n) == "ucs" else "excluded" if name_excluded(host, self.skip_names) else None
            if why and not self.fixed_ip(host):     # a fixed login IP in inventory.yaml is an explicit wish to poll it
                self._not_polled[P.strip_domain(host).lower()] = why
                continue
            e = out.setdefault(host.lower(), [host, [], [], ""])
            e[1] = list(dict.fromkeys(e[1] + ips))
            e[2] = list(dict.fromkeys(e[2] + (n.get("mgmt_ips") or [])))
            e[3] = (e[3] + " " + (n.get("platform") or "") + " " + (n.get("description") or "")).strip()
        return [tuple(v) for v in out.values()]

    def _neighbor_ips(self, d):
        """Short form for tests: the preferred IP per neighbour to be polled."""
        return [r[0] for h, ips, mgmt, _ in self._neighbor_targets(d) for r in [self._rank_ips(h, ips, mgmt)] if r]

    def _resolve_seeds(self):
        import socket
        out = []
        for h in self.inv.get("seeds") or []:
            h = str(h).strip()
            try:
                ipaddress.ip_address(h)
                out.append(h)
                continue
            except ValueError:
                pass
            if self.demo_dir or self.jump is not None:
                out.append(h)      # via jumphost: the name is resolved by the jumphost
                continue
            try:
                ip = socket.gethostbyname(h)
                self.progress(f"{h} → {ip}")
                out.append(ip)
            except OSError:
                self.errors.append({"ip": h, "error": "hostname not resolvable (DNS)", "reason": "dns"})
                self.progress(f"  ✗ {h}: hostname not resolvable (DNS)")
        return list(dict.fromkeys(out))

    def _sweep(self):
        """IP list mode: expand the list and check port 22 on all addresses in parallel. -> addresses with SSH."""
        from . import scope as scope_mod
        from concurrent.futures import ThreadPoolExecutor as TPE
        targets = scope_mod.expand(self.inv.get("targets") or [])
        self.stat["phase"] = f"Checking port 22 on {len(targets)} address(es)"
        self.progress(f"IP list: {len(targets)} address(es) – checking port 22")
        t0 = time.time()
        if self.demo_dir:
            dd = os.path.join(self.demo_dir, "devices")
            have = set(os.listdir(dd)) if os.path.isdir(dd) else set()
            res = [(ip, None if ip in have else "timeout") for ip in targets]
        elif self.jump is not None:
            res = [(ip, None) for ip in targets]          # via jumphost: no TCP pre-check, short channel timeout
        else:
            to = float(self.inv.get("sweep_timeout", 1.0) or 1.0)
            with TPE(max_workers=min(64, max(1, len(targets)))) as ex:
                res = list(zip(targets, ex.map(lambda ip: probe_ssh(ip, timeout=to), targets)))
        open_ = [ip for ip, r in res if r is None]
        self.stat["phase"] = "Polling devices"
        self.sweep = {"targets": len(targets), "ssh": len(open_), "refused": sum(1 for _, r in res if r == "refused"),
                      "seconds": round(time.time() - t0, 1)}
        self.progress(f"  {len(open_)} of {len(targets)} address(es) answer on port 22 ({self.sweep['seconds']} s)")
        return open_

    def crawl(self):
        """Discovery via CDP/LLDP with a work queue: as soon as a switch has delivered its neighbours (at the very
        start of its polling), they start – regardless of how long other switches still need.
        One device = one hostname; it is polled exactly once (see _rank_ips for the choice of IP)."""
        self._lock = threading.Lock()
        self._done_hosts, self._queued_hosts = set(), set()
        self._depth, self._dev_by_key, self._ip_key, self._cut = {}, {}, {}, set()
        self._t0 = time.time()
        ip_mode = self.inv.get("scan_mode") == "ips"
        if ip_mode:
            self.inv = dict(self.inv, scope=[])      # the list itself limits the scan; 'Stay within' is CDP only
            seeds = self._sweep()
            # only the listed addresses; with 'neighbours' additionally their direct CDP/LLDP neighbours
            self._max_depth = 1 if self.inv.get("target_neighbors") else 0
        else:
            seeds = self._resolve_seeds()
            self._max_depth = max_hops(self.inv)
        self._seen_ips = set(seeds)
        self._seed_ips = set() if ip_mode else set(seeds)     # checked for 'Cisco device' (see NotCisco)
        self._pending = 0
        self._idle = threading.Condition(self._lock)
        self.precheck(seeds)
        self._stop_if_cancelled()
        self._pool = ThreadPoolExecutor(max_workers=self.workers)
        self.progress(f"Starting with {len(seeds)} {'address(es) from the IP list' if ip_mode else 'seed(s)'}, "
                      f"{self.workers} parallel sessions"
                      + (" – quick scan" if self.previous else "")
                      + (f" – via jumphost {self.jump.label()}" if self.jump is not None else ""))
        with self._lock:
            for ip in seeds:
                self._submit((None, [ip]), 0)
            if ip_mode:
                # devices with a fixed login IP ('Login IP for the next scan') are polled although not in the list
                for e in self.inv.get("devices") or []:
                    host = e.get("hostname") or e.get("name")
                    if not (e.get("ip") and host) or e["ip"] in self._seen_ips or \
                            e.get("type") not in (None, "switch", "router"):
                        continue
                    k = str(host).lower()
                    self._queued_hosts.add(k)
                    self._depth[k] = 0
                    self._seen_ips.add(e["ip"])
                    self._ip_key.setdefault(e["ip"], k)
                    self.progress(f"  + {host} ({e['ip']}) queued – fixed login IP")
                    self._submit((host, [e["ip"]]), 0)
            if self.previous and not ip_mode:   # quick scan: all known switches at once, without waiting
                known = [n for n in self._prev.values() if n.get("ip") and n["ip"] not in seeds
                         and (self._max_depth is None or int(n.get("depth") or 0) <= self._max_depth)]
                self.progress(f"Quick scan: polling {len(known)} known switches right away")
                for n in sorted(known, key=lambda n: n["id"]):
                    fixed = self.fixed_ip(n["id"])
                    ips = list(dict.fromkeys(([fixed] if fixed else []) + [n["ip"]] +
                                             self._rank_ips(n["id"], n.get("ips") or [])))
                    self._queued_hosts.add(str(n["id"]).lower())
                    self._depth[str(n["id"]).lower()] = int(n.get("depth") or 0)
                    self._seen_ips |= set(ips)
                    self._submit((n["id"], ips), int(n.get("depth") or 0))
        with self._idle:
            while self._pending:
                self._idle.wait()
        self._pool.shutdown(wait=True)
        self._report_cancelled()
        if self.not_cisco and not self.aborted:
            self.progress(f"⚠ {len(self.not_cisco)} device(s) of other vendors not polled: "
                          + ", ".join(f"{b['host'] or b['ip']} ({b['vendor']})" for b in self.not_cisco))
        # order independent of which switch finished first: by hop distance, then hostname
        self.devices = dict(sorted(self.devices.items(), key=lambda kv: (kv[1].get("depth", 0), kv[1]["hostname"].lower())))
        self.errors.sort(key=lambda e: tuple(int(o) if o.isdigit() else 0 for o in str(e["ip"]).split(".")))
        self.timing = self._timing_report()

    def _crawl_round(self, items):
        """Further polling round with the state of the crawl (e.g. a neighbour via the gateway IP).
        New neighbours of these devices are polled as usual."""
        self._pool = ThreadPoolExecutor(max_workers=self.workers)
        with self._lock:
            for item, depth in items:
                self._submit(item, depth)
        with self._idle:
            while self._pending:
                self._idle.wait()
        self._pool.shutdown(wait=True)
        self._report_cancelled()
        self.devices = dict(sorted(self.devices.items(), key=lambda kv: (kv[1].get("depth", 0), kv[1]["hostname"].lower())))
        self.errors.sort(key=lambda e: tuple(int(o) if o.isdigit() else 0 for o in str(e["ip"]).split(".")))
        self.timing = self._timing_report()

    def _report_cancelled(self):
        n, self._n_cancelled = getattr(self, "_n_cancelled", 0), 0
        if n:
            self.progress(f"  ✗ {n} device(s) not polled – scan stopped")

    def _submit(self, item, depth):   # call only while holding the lock
        self._pending += 1
        self.stat["submitted"] += 1
        self._pool.submit(self._worker, item, depth)

    def _worker(self, item, depth):
        d = None
        try:
            if self.inv.get("scan_mode") == "ips" and item[0] is None:
                with self._lock:      # address of a device that is already polled (e.g. a second SVI) – skip
                    own = self._ip_key.get(item[1][0])
                if own is not None and own in self._done_hosts:
                    self.progress(f"  = {item[1][0]} belongs to {own} – already polled")
                    return
            d = self._safe_collect(item, early=lambda dd: self._early(dd, depth))
            if d is not None:
                with self._lock:
                    if d["version"].get("kind") == "ap":
                        self.ap_logins[d["ip"]] = d
                    else:
                        self.devices[d["ip"]] = d
        finally:
            self.stat["finished"] += 1
            for ip in item[1]:
                self.stat["active"].pop(ip, None)
            with self._idle:
                self._pending -= 1
                self._idle.notify_all()

    def _early(self, d, depth):
        """In the middle of polling: claim the device and queue its neighbours right away."""
        key = d["hostname"].lower()
        with self._lock:
            # a shorter path may have been found while this device was waiting in the queue
            depth = min(depth, self._depth.get(key, depth))
            d["depth"] = depth
            exp = self._expect_host.get(d["ip"])
            if exp and P.strip_domain(d["hostname"]).lower() != P.strip_domain(exp).lower():
                raise HostMismatch(d["hostname"], exp)
            if key in self._done_hosts:
                raise DuplicateDevice(d["hostname"])
            self._done_hosts.add(key)
            self._cut.discard(P.strip_domain(key))
            self._depth[key] = depth
            self._dev_by_key[key] = d
            own = {a for a in (d.get("interfaces_ip") or {}).values() if a} | {d["ip"]}
            self._seen_ips |= own
            for a in own:
                self._ip_key.setdefault(a, key)
            if d["version"].get("kind") == "ap":
                self.progress(f"  → {d['hostname']} ({d['ip']}) is an access point, not treated as a switch")
                raise DuplicateDevice(d["hostname"], ap=d)
            if d["version"].get("kind") == "wlc" and not P.is_c9800(d["version"].get("model")):
                self.progress(f"  → {d['hostname']} ({d['ip']}) is a wireless controller (not a C9800) – skipped "
                              "(set it as WLC in the scan dialog for the AP list)")
                raise DuplicateDevice(d["hostname"])
            if d["version"].get("kind") == "wlc":
                self.progress(f"  → {d['hostname']} ({d['ip']}) is a C9800 wireless controller – uplinks, HA and APs")
            self._expand(d, depth)

    def _expand(self, d, depth):
        """Queue the neighbours of a polled device (call only while holding the lock).

        Hop count = shortest path from a seed: a neighbour that is already known via a longer path gets the shorter
        distance (_relax) – otherwise, with parallel polling in rings, the first path found would count and a hop
        limit could cut off switches that are actually closer."""
        if self.cancelled.is_set():       # stopped: queue nothing more
            return
        limit = self._max_depth is not None and depth >= self._max_depth
        for host, ips, mgmt, hint in self._neighbor_targets(d):
            k = host.lower()
            if hint:
                self._hints.setdefault(k, hint)
            known = k if (k in self._done_hosts or k in self._queued_hosts) else \
                next((self._ip_key[ip] for ip in ips if ip in self._ip_key), None)
            if known is not None or any(ip in self._seen_ips for ip in ips):
                if known is not None:
                    self._relax(known, depth + 1)
                continue
            if limit and not self.fixed_ip(host):    # a fixed login IP is an explicit wish to poll the device
                self._cut.add(P.strip_domain(k))        # seen, but beyond the hop limit
                continue
            ranked = self._rank_ips(host, ips, mgmt)
            if not ranked:
                continue
            self._queued_hosts.add(k)
            self._cut.discard(P.strip_domain(k))
            self._depth[k] = depth + 1
            self._seen_ips |= set(ranked)
            for ip in ranked:
                self._ip_key.setdefault(ip, k)
            drv = self.driver(ranked[0], host)
            self.progress(f"  + {host} ({ranked[0]}) queued, seen by {d['hostname']}"
                          + (f" · driver {drv}" if drv != "cisco_ios" else ""))
            self._submit((host, ranked), depth + 1)

    def _relax(self, key, depth):
        """Shorter path to an already known device: lower its hop count and pass it on to its neighbours."""
        cur = self._depth.get(key)
        if cur is not None and depth >= cur:
            return
        self._depth[key] = depth
        d = self._dev_by_key.get(key)
        if d is None:           # still queued: _early takes the smaller value
            return
        d["depth"] = depth
        self._expand(d, depth)  # within the limit now? -> neighbours that were cut off are queued

    def _timing_report(self):
        devs = {}
        for d in list(self.devices.values()) + list(self.ap_logins.values()):
            t = d.get("timing") or {}
            devs[d["hostname"]] = t
        total = round(time.time() - self._t0, 2)
        cmds = [(h, k, sec) for h, t in devs.items() for k, sec in (t.get("commands") or {}).items()]
        run_n = len(cmds)
        skip_n = sum(len(t.get("skipped") or []) for t in devs.values())
        disp = lambda c: c.split(" | ")[0] + (" (filtered)" if " | " in c else "")   # noqa: E731
        names = {k: _CMD_NAMES.get(k) or disp(COMMANDS.get(k, k)) for t in devs.values()
                 for k in list(t.get("commands") or {}) + list(t.get("skipped") or [])}
        rep = {"total": total, "workers": self.workers, "devices": devs, "commands_run": run_n, "names": names,
               "logins": self.logins if self._keep else None,
               "mode": "quick" if self.previous else "full",
               "commands_skipped": skip_n,
               "slowest_commands": [{"device": h, "command": names.get(k, k), "key": k, "seconds": sec}
                                    for h, k, sec in sorted(cmds, key=lambda x: -x[2])[:8]],
               "slowest_devices": sorted(({"device": h, "seconds": t.get("total"), "login": t.get("login")}
                                          for h, t in devs.items() if t.get("total") is not None),
                                         key=lambda x: -x["seconds"])[:8]}
        sd = rep["slowest_commands"][:1]
        if not getattr(self, "_rescanning", False):   # a re-scan keeps the timing of the last full scan
            self.progress(f"Scan finished in {total:.1f} s · {len(devs)} device(s) · {run_n} commands, {skip_n} skipped" +
                          (f" · slowest: {sd[0]['device']} {sd[0]['command']} ({sd[0]['seconds']:.1f} s)" if sd else ""))
        return rep

    def fixed_ip(self, host):
        """Fixed login IP of a device ('Login IP for the next scan' / devices: in inventory.yaml) or None."""
        h = P.strip_domain(str(host or "")).lower()
        for e in self.inv.get("devices") or []:
            name = P.strip_domain(str(e.get("hostname") or e.get("name") or "")).lower()
            if e.get("ip") and name and name == h:
                return e["ip"]
        return None

    def _rank_ips(self, host, ips, mgmt=()):
        """Order of login attempts: entry in inventory.yaml > management network > CDP management address >
        order as reported. Addresses outside the scope are dropped."""
        pref = self.fixed_ip(host)
        nets = []
        for n in self.inv.get("mgmt_networks") or []:
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass

        def in_mgmt(ip):
            try:
                return any(ipaddress.ip_address(ip) in n for n in nets)
            except ValueError:
                return False

        cands = list(dict.fromkeys(([pref] if pref else []) + list(ips)))
        cands = [ip for ip in cands if ip == pref or _in_scope(ip, self.inv.get("scope"))]
        return sorted(cands, key=lambda ip: (ip != pref, not in_mgmt(ip), ip not in mgmt, cands.index(ip)))

    def _not_cisco(self, ip, host, e):
        """A device is no Cisco device: not polled (drawn from CDP/LLDP of its neighbours). If no seed is a Cisco
        device, the scan is stopped."""
        seed = ip in getattr(self, "_seed_ips", ())
        with self._lock:
            self.not_cisco.append({"ip": ip, "vendor": e.vendor, "host": host or e.hostname, "seed": seed})
            bad = [b for b in self.not_cisco if b["seed"]]
        self.errors.append({"ip": ip, "error": f"{ip}: not a Cisco device (show version: {e.vendor}) – not polled",
                            "reason": "vendor", "host": host or e.hostname, "tried": [ip]})
        if not seed:
            self.progress(f"  ⚠ {host or e.hostname or ip} ({ip}) is not a Cisco device (show version: {e.vendor}) "
                          "– not polled")
            return
        self.progress(f"  ⚠ Seed {ip} is not a Cisco device (show version: {e.vendor}) – not polled")
        if len(bad) < len(self._seed_ips):
            self.progress("    The scan continues with the other seed(s).")
            return
        what = (f"Seed {ip} is not a Cisco device (show version: {e.vendor})" if len(bad) == 1 else
                "None of the seeds is a Cisco device (" + ", ".join(f"{b['ip']}: {b['vendor']}" for b in bad) + ")")
        self._abort(f"{what}. YANT polls Cisco IOS, IOS-XE and NX-OS only – choose a Cisco switch as seed. "
                    "The previous data is unchanged.")

    def _safe_collect(self, item, early=None):
        host, ips = item
        tried = []
        for i, ip in enumerate(ips):
            try:
                self._check(*ips)
                if not self.demo_dir and self.inv.get("probe_timeout", 3) and self.jump is None:
                    # quick test of port 22: unreachable IPs cost a few seconds instead of the SSH timeout
                    # (via jumphost the channel itself is opened with a short timeout, see session())
                    r = probe_ssh(ip, timeout=float(self.inv.get("probe_timeout", 3)))
                    if r:
                        raise SessionError(f"{ip}: {ACCESS[r][0]} (port 22, pre-check)", r)
                d = self.collect(ip, early=early, host=host) if early else self.collect(ip, host=host)
                self._login_result(ip)
                d["login_ip"] = ip
                d["tried_ips"] = tried
                self.progress(f"  ✓ {d['hostname']} ({ip})" + (f" – after {len(tried)} other IP(s)" if tried else ""))
                return d
            except NotCisco as e:
                self._login_result(ip)
                self._not_cisco(ip, host, e)
                return None
            except HostMismatch as e:
                self.progress(f"  ✗ {ip} is {e.hostname}, not {e.expected} – ignored")
                self.gw_notes.append({"host": e.expected, "ip": ip, "result": "mismatch", "found": e.hostname})
                return None
            except DuplicateDevice as e:
                if e.ap is not None:           # AP: login worked, but it is not treated as a switch
                    e.ap["login_ip"] = ip
                    with self._lock:
                        self.ap_logins[ip] = e.ap
                else:
                    self.progress(f"  = {e.hostname} ({ip}) is already being polled – skipped")
                return None
            except SessionError as e:
                known = self._login_result(ip, e.reason)
                if e.reason == "auth" and known:      # the password works elsewhere: this device does not know the account
                    e = SessionError(f"{e} – user '{self._user(ip)}' works on other devices: other credentials "
                                     "needed here?", "auth")
                tried.append({"ip": ip, "reason": e.reason, "error": str(e)})
                if e.reason in ("jump", "hostkey", "forwarding"):
                    break        # jumphost problem: further IPs would fail the same way
                # try the next IP only if "unreachable" – not with wrong credentials,
                # otherwise the account might get locked
                if e.reason in ("timeout", "refused") and i + 1 < len(ips):
                    self.progress(f"  … {host or ip}: {ip} {e.reason}, trying {ips[i + 1]}")
                    continue
                break
            except Exception as e:  # parser/unexpected errors must not abort the scan
                log.exception("Error polling %s", ip)
                tried.append({"ip": ip, "reason": "error", "error": f"{e.__class__.__name__}: {e}"})
                break
        last = tried[-1]
        detail = "; ".join(f"{t['ip']}: {t['error'].split(': ', 1)[-1]}" for t in tried) if len(tried) > 1 else last["error"]
        for t in tried:   # every IP tried gets the error so that the node finds it
            self.errors.append({"ip": t["ip"], "error": detail, "reason": last["reason"], "host": host,
                                "tried": [x["ip"] for x in tried]})
        if last["reason"] == "cancelled":      # after a stop: one summary line instead of one per device
            with self._lock:
                self._n_cancelled = getattr(self, "_n_cancelled", 0) + 1
            return None
        self.progress(f"  ✗ {host or ips[0]}: {detail}")
        return None

    # ------------------------------------------------------------ Modell bauen
    def build(self):
        nodes = {}
        by_ip = {}
        for ip, d in self.devices.items():
            nid = d["hostname"]
            v = d["version"]
            nodes[nid] = {
                "id": nid, "hostname": nid, "ip": ip, "type": v.get("kind") or "switch", "managed": True, "source": "ssh",
                "platform": v.get("model"), "version": v.get("version"), "serial": v.get("serial"),
                "uptime": v.get("uptime"), "reload_reason": v.get("reload_reason"), "restarted_at": v.get("restarted_at"),
                "sw_mode": v.get("sw_mode"), "stp": d["stp"], "stp_log": d["stp_log"], "vtp": d["vtp"],
                "mgmt": d["mgmt"], "gateways": d["gateways"], "poe": d["poe"], "lldp_off": d.get("lldp_off"),
                "routing": d["routing"], "interfaces_prefix": d["interfaces_prefix"], "vlans": d["vlans"],
                "macs": d["macs"], "int_status": d["int_status"], "trunks": d.get("trunks"), "int_errors": d["int_errors"],
                "errdisabled": d["errdisabled"], "cpu": d["cpu"], "hw": d.get("hw"), "stack": d["stack"],
                "wlc": {k: v for k, v in d["wlc"].items() if k != "ap_list"} if d.get("wlc") else None, "ifstats": d["ifstats"], "portchannels": d["po"],
                "interfaces_ip": d["interfaces_ip"], "ipv6": d.get("ipv6"), "own_macs": d.get("own_macs", []),
                "ips": sorted({a for a in (d.get("interfaces_ip") or {}).values() if a and a != ip},
                              key=lambda x: tuple(int(o) for o in x.split("."))),
                "tried_ips": [t["ip"] for t in d.get("tried_ips") or []],
                "routing_protos": d.get("routing_protos"), "depth": d.get("depth", 0),
                "os": d.get("os", "ios"), "driver": d.get("driver"), "vpc": d.get("vpc"),
                "login_via_gateway": ip in self._expect_host or None,
                "rib": d.get("rib"), "rib_info": d.get("rib_info"), "ip_protocols": d.get("ip_protocols"),
                "ospf_ext": d.get("ospf_ext"), "statics": d.get("statics"),
                "if_vrf": d.get("if_vrf") or None, "vrf_protos": d.get("vrf_protos") or None,
                "arp": d.get("arp"), "clock": d.get("clock"), "ntp": d.get("ntp"), "inconsistent": d.get("inconsistent", []), "fhrp": [dict(e, own_ip=(d.get("interfaces_ip") or {}).get(e["interface"])) for e in d.get("fhrp", [])],
            }
            by_ip[ip] = nid
            for a in (d.get("interfaces_ip") or {}).values():   # every IP of the device leads to the same node
                if a:
                    by_ip.setdefault(a, nid)

        def po_of(nid, ifname):
            node = nodes.get(nid)
            if not node or not node.get("managed"):
                return ifname
            for po, mem in (node.get("portchannels") or {}).items():
                if ifname in mem:
                    return po
            return ifname

        phys = {}
        native = {}
        for ip, d in self.devices.items():
            a = d["hostname"]
            for n in d["cdp"] + d["lldp"]:
                nips = n.get("ips") or ([n["ip"]] if n.get("ip") else [])
                b = next((by_ip[x] for x in nips if x in by_ip), None) or n["hostname"]
                cls = _classify_neighbor(n)
                if b in nodes and not nodes[b].get("managed") and cls in ("ap", "phone", "firewall") \
                        and nodes[b]["type"] in ("switch", "router", "unknown"):
                    # first created as "Switch" via LLDP, CDP knows better
                    nodes[b].update(type=cls, platform=n.get("platform") or nodes[b].get("platform"))
                    nodes[b].pop("note", None)
                if b not in nodes:
                    nodes[b] = {"id": b, "hostname": b, "ip": n.get("ip"), "type": "switch" if cls == "ucs" else cls,
                                "managed": False, "source": n["protocol"], "platform": n.get("platform"),
                                "detected_via": n["protocol"].upper(), "depth": d.get("depth", 0) + 1}
                if not nodes[b].get("managed"):
                    nodes[b]["caps"] = sorted(set(nodes[b].get("caps") or []) | set(n.get("capabilities") or []))
                    if nodes[b]["type"] == "switch":
                        nodes[b]["note"] = "Switch seen via CDP/LLDP, but not polled (scope/login?)"
                if not nodes[b].get("managed"):   # collect all reported addresses, best first
                    allips = list(dict.fromkeys(([nodes[b]["ip"]] if nodes[b].get("ip") else []) + nips +
                                                nodes[b].get("ips", [])))
                    ranked = self._rank_ips(b, allips, set(n.get("mgmt_ips") or [])) or allips
                    nodes[b]["ip"] = ranked[0] if ranked else None
                    nodes[b]["ips"] = [x for x in allips if x != nodes[b]["ip"]]
                key = tuple(sorted([(a, n["local_if"]), (b, n.get("remote_if") or "?")]))
                ent = phys.setdefault(key, {"protocols": set(), "duplex": set()})
                ent["protocols"].add(n["protocol"])
                if n.get("duplex"):
                    ent["duplex"].add(n["duplex"].lower())
                if "native_vlan" in n:
                    # a reports: native VLAN of neighbour b on b_if
                    native[(b, n.get("remote_if"))] = n["native_vlan"]

        logical = {}
        for (sa, sb), ent in phys.items():
            (a, ia), (b, ib) = sa, sb
            la, lb = po_of(a, ia), po_of(b, ib)
            key = tuple(sorted([(a, la), (b, lb)]))
            L = logical.setdefault(key, {"members": [], "protocols": set(), "duplex": set()})
            first = key[0][0]
            L["members"].append([ia, ib] if first == a else [ib, ia])
            L["protocols"] |= ent["protocols"]
            L["duplex"] |= ent["duplex"]

        links = []
        for i, ((sa, sb), L) in enumerate(sorted(logical.items())):
            (a, ia), (b, ib) = sa, sb
            link = {"id": f"l{i}", "a": a, "a_if": ia, "b": b, "b_if": ib,
                    "members": sorted(L["members"]), "protocols": sorted(L["protocols"]), "warnings": []}
            na = [native.get((a, m[0])) for m in L["members"]]
            nb = [native.get((b, m[1])) for m in L["members"]]
            for x, y in zip(na, nb):
                if x is not None and y is not None and x != y:
                    link["warnings"].append(f"Native VLAN Mismatch ({x} ≠ {y})")
                    break
            if len(L["duplex"]) > 1:
                link["warnings"].append("Duplex Mismatch")
            links.append(link)

        # devices where the login worked but which turned out to be APs
        for ip, d in self.ap_logins.items():
            for nd in nodes.values():
                if nd.get("ip") == ip or nd["id"] == d["hostname"]:
                    nd.update(type="ap", platform=d["version"].get("model") or nd.get("platform"),
                              serial=d["version"].get("serial"))
                    nd.pop("note", None)
        self.nodes, self.links = nodes, links
        self._access_status(phys_seen=phys)
        return nodes, links

    def _access_status(self, phys_seen):
        """Record the reason for switches/routers seen via CDP/LLDP but not polled."""
        from .collector import ACCESS
        err = {e["ip"]: e for e in self.errors}
        seen_by = {}
        for (sa, sb) in phys_seen:
            for (x, xi), (y, yi) in ((sa, sb), (sb, sa)):
                seen_by.setdefault(y, []).append(f"{x} {xi}")
        crawl_caps = set(self.inv.get("crawl_capabilities", ["Switch"]))
        for nid, n in self.nodes.items():
            if n.get("managed") or n.get("type") not in ("switch", "router"):
                continue
            ip = n.get("ip")
            allips = ([ip] if ip else []) + (n.get("ips") or [])
            e = next((err[x] for x in allips if x in err), None) or \
                next((x for x in self.errors if str(x.get("host") or "").lower() == str(nid).lower()), None)
            if not ip and not e:
                r = "no_ip"
            elif e:
                r = e.get("reason", "error")
                if e["ip"] != ip and e["ip"] not in self._expect_host:   # the node shows the IP the login was attempted on
                    n["ips"] = [x for x in allips if x != e["ip"]]
                    n["ip"] = e["ip"]
                n["tried_ips"] = e.get("tried", [])
            elif not any(_in_scope(x, self.inv.get("scope")) for x in allips):
                r = "out_of_scope"
            elif P.strip_domain(str(nid)).lower() in self._not_polled:
                r = self._not_polled[P.strip_domain(str(nid)).lower()]
            elif P.strip_domain(str(nid)).lower() in getattr(self, "_cut", ()):
                r = "not_listed" if self.inv.get("scan_mode") == "ips" else "hop_limit"
            else:
                r = "not_crawled"
            detail = e.get("error") if e else None
            n["access"] = {"status": r, "text": ACCESS[r][0], "hint": ACCESS[r][1], "detail": detail,
                           "seen_by": sorted(set(seen_by.get(nid, [])))}
            n.pop("note", None)

    # ------------------------------------------------------------ Firewall/Gateway
    def detect_gateways(self, data_dir=None):
        known_ips = {n["ip"] for n in self.nodes.values() if n.get("ip")}
        # default gateway is a polled device (e.g. router with several SVIs)? Then no extra node
        own = {}
        for d in self.devices.values():
            for a in (d.get("interfaces_ip") or {}).values():
                if a:
                    own[a] = d["hostname"]
        vips = {}   # virtual IP (HSRP/VRRP/GLBP) -> all devices of the group
        for d in self.devices.values():
            for e in d.get("fhrp") or []:
                vips.setdefault(e["vip"], []).append((d["hostname"], e["proto"]))
        for d in self.devices.values():
            for g in d["gateways"]:
                if g in vips:
                    for nid, proto in vips[g]:
                        if nid not in self.nodes:
                            continue
                        nd = self.nodes[nid]
                        if d["hostname"] not in nd.setdefault("gateway_for", []):
                            nd["gateway_for"].append(d["hostname"])
                        if g not in nd.setdefault("gateway_ips", []):
                            nd["gateway_ips"].append(g)
                        nd["gateway_via"] = proto
                    continue
                nid = own.get(g) or next((n["id"] for n in self.nodes.values() if n.get("ip") == g), None)
                if nid and nid in self.nodes:
                    gf = self.nodes[nid].setdefault("gateway_for", [])
                    if d["hostname"] not in gf:
                        gf.append(d["hostname"])
                    self.nodes[nid].setdefault("gateway_ips", [])
                    if g not in self.nodes[nid]["gateway_ips"]:
                        self.nodes[nid]["gateway_ips"].append(g)
        known_ips |= set(own) | set(vips)
        cands = []
        for d in self.devices.values():
            for g in d["gateways"]:
                if g not in known_ips and g not in cands:
                    cands.append(g)
        isl = set()  # inter-switch ports (no endpoints)
        for l in self.links:
            if self.nodes[l["a"]].get("managed") and self.nodes[l["b"]].get("managed"):
                isl.add((l["a"], l["a_if"]))
                isl.add((l["b"], l["b_if"]))
                for m in l["members"]:
                    isl.add((l["a"], m[0]))
                    isl.add((l["b"], m[1]))
        devs = list(self.devices.items())
        for gw in cands:
            # all switches in parallel over the open sessions; the first hit in device order counts (as before)
            arps = self._ask_all(devs, lambda d: f"show ip arp {gw}" + (" vrf all" if d.get("os") == "nxos" else ""),
                                 P.parse_arp)
            mac = next((a["mac"] for arp in arps if arp for a in arp if a["ip"] == gw), None)
            if not mac:
                self.progress(f"  Gateway {gw}: no ARP entry")
                continue
            attach = None
            mts = self._ask_all(devs, lambda d: f"show mac address-table address {mac}", P.parse_mac_table)
            for (ip, d), mt in zip(devs, mts):
                for e in mt or []:
                    if (d["hostname"], e["port"]) not in isl:
                        attach = (d["hostname"], e["port"], e["vlan"])
                        break
                if attach:
                    break
            ven = oui.vendor(mac, data_dir)
            users = [d["hostname"] for d in self.devices.values() if gw in d["gateways"]]
            # the port leads to a neighbour that was not polled (scope, timeout …)? The gateway is usually this
            # neighbour itself (Layer 3 switch with several SVIs) – or a device behind it
            nb = self._neighbor_on(attach) if attach else None
            other_vendor = bool(ven) and (oui.is_firewall_vendor(ven) or "cisco" not in ven.lower())
            if nb is not None and nb.get("type") in ("switch", "router"):
                if not other_vendor and self._gateway_retry(nb, gw):
                    continue
                mismatch = any(x["ip"] == gw and x["result"] == "mismatch" for x in self.gw_notes)
                if mismatch:
                    pass        # the gateway IP answered as a different device: a device behind the neighbour
                elif not ven or "cisco" in ven.lower() or (not oui.is_firewall_vendor(ven) and
                                                        ("Router" in (nb.get("caps") or []) or nb["type"] == "router")):
                    # login not possible: assume the gateway IP belongs to the neighbour (no extra box)
                    nb.setdefault("gateway_for", [])
                    nb["gateway_for"] += [u for u in users if u not in nb["gateway_for"]]
                    nb.setdefault("gateway_ips", [])
                    if gw not in nb["gateway_ips"]:
                        nb["gateway_ips"].append(gw)
                    nb["ips"] = sorted(set(nb.get("ips") or []) | {gw} - {nb.get("ip")})
                    nb.setdefault("suggested_ips", [])
                    if gw not in nb["suggested_ips"]:
                        nb["suggested_ips"].append(gw)
                    nb["gateway_assumed"] = (f"{gw} for {', '.join(users)} – its MAC {mac} is learned on {attach[0]} "
                                             f"{short(attach[1])} towards this switch, presumably an SVI of this switch")
                    self.progress(f"  Gateway {gw}: presumably {nb['id']} itself (MAC {mac} on {attach[0]} {attach[1]})")
                    continue
                # a different device behind the neighbour (e.g. firewall): draw it behind the neighbour
                attach = (nb["id"], "?", attach[2])
            ntype = "firewall" if oui.is_firewall_vendor(ven) else "gateway"
            nid = f"{ven or 'Gateway'} {gw}"
            via = "default gateway + ARP + MAC address table" + (" + OUI" if ven else "")
            self.nodes[nid] = {"id": nid, "hostname": nid, "ip": gw, "mac": mac, "vendor": ven, "type": ntype,
                               "managed": False, "source": "gateway", "detected_via": via}
            if attach:
                self.links.append({"id": f"l{len(self.links)}", "a": attach[0], "a_if": attach[1], "b": nid,
                                   "b_if": "?", "members": [[attach[1], "?"]], "protocols": ["mac"],
                                   "vlan": int(attach[2]) if str(attach[2]).isdigit() else None,
                                   "warnings": []})
            self.progress(f"  Gateway {gw}: {ven or 'unknown vendor'} on "
                          f"{attach[0] + ' ' + attach[1] if attach else 'unknown port'}")

    # ------------------------------------------------------------ routing neighbours without CDP/LLDP
    def _isl_ports(self):
        isl = set()
        for l in self.links:
            if self.nodes[l["a"]].get("managed") and self.nodes[l["b"]].get("managed"):
                isl.add((l["a"], l["a_if"]))
                isl.add((l["b"], l["b_if"]))
                for m in l["members"]:
                    isl.add((l["a"], m[0]))
                    isl.add((l["b"], m[1]))
        return isl

    def _link_at(self, host, ifn):
        for l in self.links:
            for x, i in (("a", 0), ("b", 1)):
                if l[x] == host and (l[f"{x}_if"] == ifn or any(m[i] == ifn for m in l["members"])):
                    return l
        return None

    def detect_routing_peers(self, data_dir=None):
        """Routing neighbours (OSPF/EIGRP/BGP/IS-IS) without a CDP/LLDP link: find them and draw them.

        - polled device or known neighbour (by IP): nothing to add – the analysis connects them
        - routed port without CDP/LLDP: router box directly on that port
        - SVI: ARP -> MAC -> port in the MAC address table; an unpolled CDP neighbour on that port is the
          router itself (Cisco/unknown vendor), otherwise a box on that port
        - nothing found (tunnel, no ARP entry): box without a physical link, only the routing adjacency"""
        own = {}
        for d in self.devices.values():
            for a in (d.get("interfaces_ip") or {}).values():
                if a:
                    own[a] = d["hostname"]
        known = {}
        for n in self.nodes.values():
            for a in [n.get("ip")] + list(n.get("ips") or []) + list(n.get("routing_ips") or []):
                if a:
                    known.setdefault(a, n["id"])
        isl = None
        arp_cache, mac_cache = {}, {}
        for ip, d in list(self.devices.items()):
            host = d["hostname"]
            for proto, rid, addr, ifn, state in routing_neighbors(d):
                if not addr or addr in own or addr in known:
                    continue
                kn = self.nodes.get(known.get(rid)) if rid and rid != addr else None
                if kn is not None and not kn.get("managed") and kn.get("type") in ("switch", "router", None):
                    # router ID = address of a known (unpolled) neighbour, e.g. outside the hop limit / IP list
                    kn.setdefault("routing_ips", [])
                    if addr not in kn["routing_ips"]:
                        kn["routing_ips"].append(addr)
                    kn.setdefault("routing_peers", []).append({"proto": proto, "node": host, "interface": ifn,
                                                               "neighbor": rid, "address": addr, "state": state})
                    known[addr] = kn["id"]
                    continue
                if ifn and not ifn.startswith(("Vlan", "Tunnel", "BDI")) and self._link_at(host, ifn):
                    continue        # routed port with CDP/LLDP link: handled by the link analysis
                attach, mac, ven = None, None, None
                if ifn and not ifn.startswith(("Vlan", "Tunnel", "BDI", "Loopback")):
                    attach = (host, ifn, None)          # routed port: the neighbour sits directly on it
                elif ifn and ifn.startswith(("Vlan", "BDI")):
                    if addr not in arp_cache:
                        cmd = f"show ip arp {addr}" + (" vrf all" if d.get("os") == "nxos" else "")
                        try:
                            with self.session(ip, host) as s:
                                arp_cache[addr] = next((a for a in P.parse_arp(s.run(cmd)) if a["ip"] == addr), None)
                        except SessionError:
                            arp_cache[addr] = None
                    hit = arp_cache[addr]
                    mac = hit["mac"] if hit else None
                    if mac:
                        isl = isl if isl is not None else self._isl_ports()
                        if mac not in mac_cache:
                            mac_cache[mac] = None
                            # the switch with the adjacency first, then the others – all in parallel
                            order = [(ip, d)] + [(i2, d2) for i2, d2 in self.devices.items() if i2 != ip]
                            mts = self._ask_all(order, lambda _d: f"show mac address-table address {mac}",
                                                P.parse_mac_table)
                            for (i2, d2), mt in zip(order, mts):
                                e = next((e for e in mt or [] if (d2["hostname"], e["port"]) not in isl
                                          and e["port"].upper() not in ("CPU", "ROUTER", "SWITCH", "DROP")), None)
                                if e:
                                    mac_cache[mac] = (d2["hostname"], e["port"], e["vlan"])
                                    break
                        attach = mac_cache[mac]
                        ven = oui.vendor(mac, data_dir)
                peer = {"proto": proto, "node": host, "interface": ifn, "neighbor": rid, "address": addr, "state": state}
                nb = self._neighbor_on(attach) if attach and attach[2] is not None else None
                other_vendor = bool(ven) and (oui.is_firewall_vendor(ven) or "cisco" not in ven.lower())
                if nb is not None and nb.get("type") in ("switch", "router") and not other_vendor:
                    # the unpolled CDP/LLDP neighbour on that port is the router itself
                    nb.setdefault("routing_ips", [])
                    if addr not in nb["routing_ips"]:
                        nb["routing_ips"].append(addr)
                    nb.setdefault("routing_peers", []).append(peer)
                    known[addr] = nb["id"]
                    self.progress(f"  {proto} neighbour {addr} of {host}: presumably {nb['id']} (MAC {mac})")
                    continue
                if nb is not None:
                    attach = (nb["id"], "?", attach[2])          # other vendor behind the neighbour
                ntype = "firewall" if oui.is_firewall_vendor(ven) else "router"
                short_ven = re.sub(r"[ ,]+(Networks|Inc\.?|Ltd\.?|Corporation|Corp\.?|GmbH|Systems|Technologies)\b.*$", "",
                                   ven or "") or "Router"
                nid = f"{short_ven} {addr if not rid or rid == addr else rid}"
                via = f"{proto} neighbour of {host} {short(ifn or '?')}" + (" + ARP + MAC address table" if mac else "") + \
                    (" + OUI" if ven else "")
                n = self.nodes.get(nid)
                if n is None:
                    n = self.nodes[nid] = {"id": nid, "hostname": nid, "ip": addr, "mac": mac, "vendor": ven,
                                           "type": ntype, "managed": False, "source": "routing", "detected_via": via,
                                           "router_id": rid if rid != addr else None, "routing_ips": [addr],
                                           "routing_peers": []}
                    if attach and not self._link_at(attach[0], attach[1]) or (attach and attach[1] == "?"):
                        vlan = attach[2]
                        self.links.append({"id": f"l{len(self.links)}", "a": attach[0], "a_if": attach[1], "b": nid,
                                           "b_if": "?", "members": [[attach[1], "?"]],
                                           "protocols": ["routing" if vlan is None else "mac"],
                                           "vlan": int(vlan) if str(vlan).isdigit() else None, "warnings": []})
                    self.progress(f"  {proto} neighbour {addr} of {host} {ifn}: {ven or 'unknown vendor'}"
                                  + (f" on {attach[0]} {attach[1]}" if attach else " – port unknown"))
                elif addr not in n["routing_ips"]:
                    n["routing_ips"].append(addr)
                n["routing_peers"].append(peer)
                known[addr] = nid

    def _neighbor_on(self, attach):
        """Unpolled CDP/LLDP neighbour on the port (switch, port), or None."""
        sw, port = attach[0], attach[1]
        for l in self.links:
            for x, y in (("a", "b"), ("b", "a")):
                if l[x] == sw and (l[f"{x}_if"] == port or any(m[0 if x == "a" else 1] == port for m in l["members"])):
                    nb = self.nodes.get(l[y])
                    if nb is not None and not nb.get("managed") and l[y] != sw:
                        return nb
        return None

    def _gateway_retry(self, nb, gw):
        """Note a login attempt via the gateway IP for the next polling round (once per device)."""
        host = nb["hostname"]
        reason = (nb.get("access") or {}).get("status")
        if host.lower() in self._gw_tried or reason in ("auth", "enable") or gw in (nb.get("tried_ips") or []):
            return False
        if gw == nb.get("ip") or not _in_scope(gw, self.inv.get("scope")):
            return False
        if any(str(e.get("hostname") or e.get("name") or "").lower() == host.lower() and e.get("ip")
               for e in self.inv.get("devices") or []):
            return False     # fixed login IP in inventory.yaml – no guessing
        self._gw_tried.add(host.lower())
        self._gw_retry.append((host, gw, int(nb.get("depth") or 1)))
        return True

    def gateway_round(self, data_dir=None):
        """Neighbours that are presumably the default gateway: log in via the gateway IP, then rebuild."""
        if not self._gw_retry:
            return
        items = []
        for host, gw, depth in self._gw_retry:
            self.progress(f"  Gateway {gw} is presumably {host} – trying to log in via {gw}")
            self._expect_host[gw] = host
            items.append(((host, [gw]), depth))
        self._gw_retry = []
        self._crawl_round(items)
        for (host, (gw,)), _ in items:
            ok = any(P.strip_domain(d["hostname"]).lower() == P.strip_domain(host).lower() for d in self.devices.values())
            if ok:
                self.gw_notes.append({"host": host, "ip": gw, "result": "ok"})
        # always rebuild: newly polled devices – or, if the login failed, the gateway is assigned to the neighbour
        self.build()
        self.detect_gateways(data_dir)

    # ------------------------------------------------------------ WLC (optional)
    def query_wlc(self):
        from .collector import WLC_AP_COMMAND
        w = self.inv.get("wlc")
        host = (w.get("host") if isinstance(w, dict) else w) if w else None
        if not host:
            return None
        self.progress(f"WLC {host}: reading AP list …")
        try:
            import socket
            ip = host if (self.demo_dir or self.jump is not None) else socket.gethostbyname(host)
            with self.session(ip) as s:
                aps = P.parse_ap_summary(s.run(WLC_AP_COMMAND))
            self.progress(f"  ✓ {len(aps)} APs from the WLC")
            return {"host": host, "aps": aps}
        except (SessionError, OSError) as e:
            self.progress(f"  ✗ WLC {host}: {e}")
            self.errors.append({"ip": host, "error": f"WLC: {e}"})
            return {"host": host, "aps": [], "error": str(e)}

    def _polled_wlc(self):
        """No WLC in the scan dialog: the AP list of the C9800 controllers polled in this scan."""
        polled = [d for d in self.devices.values() if (d.get("wlc") or {}).get("ap_list") is not None]
        if not polled:
            return None
        aps, seen = [], set()
        for d in polled:
            for a in d["wlc"]["ap_list"]:
                if a["name"] not in seen:
                    seen.add(a["name"])
                    aps.append(a)
        self.progress(f"  ✓ {len(aps)} APs from {', '.join(d['hostname'] for d in polled)} (polled C9800)")
        return {"host": ", ".join(d["hostname"] for d in polled), "aps": aps, "auto": True}

    def _apply_wlc_types(self, wlc):
        """Devices the WLC knows as an AP (name or IP) are APs – whatever CDP/LLDP reports."""
        aps = (wlc or {}).get("aps") or []
        by_name = {a["name"].lower(): a for a in aps}
        by_ip = {a["ip"]: a for a in aps if a.get("ip")}
        for n in self.nodes.values():
            w = by_name.get(str(n["hostname"]).lower()) or by_ip.get(n.get("ip"))
            if not w or n.get("type") == "ap":
                continue
            if n.get("managed"):   # was wrongly polled as a switch
                keep = {k: n.get(k) for k in ("id", "hostname", "ip", "serial", "uptime", "version")}
                n.clear()
                n.update(keep)
            n.update(type="ap", managed=False, source=n.get("source") or "wlc", platform=w.get("model"),
                     mac=w.get("mac"), detected_via="WLC (show ap summary)")
            n.pop("note", None)
            n.pop("access", None)

    # ------------------------------------------------------------ Overrides
    def apply_overrides(self):
        for o in self.inv.get("devices") or []:
            for nid, n in list(self.nodes.items()):
                if (o.get("ip") and n.get("ip") == o["ip"]) or (o.get("mac") and P.norm_mac(o["mac"]) == n.get("mac")) \
                        or (o.get("hostname") and o["hostname"] == n["hostname"]):
                    for k in ("type", "tier", "label"):
                        if o.get(k):
                            n[k] = o[k]
                    if o.get("name") and o["name"] != nid:
                        n["label"] = o["name"]

    def run(self, data_dir=None, before_save=None):
        """Scan. Without data_dir nothing is written. before_save() is called before anything is written to data_dir. Without any polled device nothing is
        written: the raw data of the current map stay usable for re-scans."""
        started = datetime.datetime.now()
        self._keep = str(self.inv.get("keep_sessions", True)).lower() not in ("false", "0", "no", "off")
        try:
            self.stat["phase"] = "Polling devices"
            self.crawl()
            self._stop_if_cancelled()
            self.stat["phase"] = "Gateways, routing neighbours"
            self.build()
            self.progress("Looking for default gateways / firewalls …")
            self.detect_gateways(data_dir)
            self.gateway_round(data_dir)
            self._stop_if_cancelled()
            self.detect_routing_peers(data_dir)
            self.apply_overrides()
            self._stop_if_cancelled()
            self.stat["phase"] = "WLC / access points"
            wlc = self.query_wlc() or self._polled_wlc()
            self._apply_wlc_types(wlc)
            self._stop_if_cancelled()
        finally:
            self.close()
        if any(n.get("managed") for n in self.nodes.values()):
            if before_save:
                before_save()
            if data_dir:
                self.save_raw(data_dir, started.isoformat(timespec="seconds"))
        return {
            "wlc": wlc,
            "generated": started.isoformat(timespec="seconds"),
            "source": "demo" if self.demo_dir else "ssh",
            "seeds": self.inv.get("seeds"), "scan_mode": self.inv.get("scan_mode") or "cdp",
            "targets": self.inv.get("targets") if self.inv.get("scan_mode") == "ips" else None,
            "sweep": getattr(self, "sweep", None),
            "scope": self.inv.get("scope") or [],
            "max_hops": None if self.inv.get("scan_mode") == "ips" else max_hops(self.inv),
            "nodes": list(self.nodes.values()),
            "links": self.links,
            "errors": self.errors,
            "timing": self.timing,
        }


def progress_snapshot(disc):
    """JSON-safe copy of the live progress of a running Discovery (for /api/discover/status)."""
    if disc is None:
        return None
    st = disc.stat
    now = time.time()
    act = sorted(((ip, v["host"], v["cmd"], round(now - v["since"], 1)) for ip, v in list(st["active"].items())),
                 key=lambda x: -x[3])
    return {"phase": st["phase"], "submitted": st["submitted"], "finished": st["finished"],
            "failed": len(disc.errors), "ok": len(disc.devices), "cancelling": disc.cancelled.is_set(),
            "active": [{"ip": ip, "host": h, "cmd": c, "seconds": t, "skipping": ip in disc._skip}
                       for ip, h, c, t in act[:12]]}


# ---------------------------------------------------------------- raw device data (for re-scans of single devices)
RAW_FILE = "devices.json.gz"


def _raw_path(data_dir):
    return os.path.join(data_dir, RAW_FILE)


def _save_raw(self, data_dir, generated):
    """The polled data per device (CDP/LLDP lists etc. – the topology keeps only the processed form). Lets a
    re-scan of single devices rebuild links and analyses. No credentials in it."""
    import gzip
    import json
    try:
        os.makedirs(data_dir, exist_ok=True)
        payload = {"generated": generated, "devices": self.devices, "ap_logins": self.ap_logins, "errors": self.errors,
                   "expect_host": self._expect_host, "gw_notes": self.gw_notes, "lookups": self.lookups}
        tmp = _raw_path(data_dir) + ".tmp"
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(payload, f, default=str)
        for i in range(12):             # Dropbox or a virus scanner may hold the file for a moment
            try:
                os.replace(tmp, _raw_path(data_dir))
                break
            except PermissionError:
                if i == 11:
                    raise
                time.sleep(0.05 * (i + 1))
    except OSError as e:
        log.warning("could not save %s: %s", RAW_FILE, e)


def load_raw(data_dir):
    import gzip
    import json
    try:
        with gzip.open(_raw_path(data_dir), "rt", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


_RESCAN_TYPES = ("switch", "router", "unknown", "stp_switch")


def rescan_targets(topo, ids, neighbors=False):
    """Devices to poll for a re-scan: the selected ones (+ their direct neighbours). Only devices with an IP that
    can be logged in to – no APs, phones, firewalls or inferred devices."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    want = [i for i in ids if i in nodes]
    if neighbors:
        for l in topo["links"]:
            if l.get("inferred"):
                continue
            if l["a"] in ids and l["b"] not in want:
                want.append(l["b"])
            if l["b"] in ids and l["a"] not in want:
                want.append(l["a"])
    out = []
    for i in want:
        n = nodes[i]
        if not n.get("ip") or str(i).startswith("inf:"):
            continue
        if not n.get("managed") and n.get("type") not in _RESCAN_TYPES:
            continue
        out.append(n)
    return out


def _rescan(self, data_dir, prev, ids, neighbors=False):
    """Poll only the given devices again and rebuild the topology with the saved data of all others.
    A device that cannot be polled keeps its previous data (marked rescan_failed)."""
    raw = load_raw(data_dir)
    if raw is None:
        raise RuntimeError("A re-scan needs the data of a full scan with this version – please run a scan first.")
    if raw.get("generated") != prev.get("generated"):      # e.g. the file could not be saved: never mix two networks
        raise RuntimeError("The saved device data do not belong to this network map – please run a scan first "
                           "(a quick scan is enough), then re-scan single devices.")
    started = datetime.datetime.now()
    self._keep = True
    self.devices = raw.get("devices") or {}
    self.ap_logins = raw.get("ap_logins") or {}
    self.errors = raw.get("errors") or []
    self._expect_host.update(raw.get("expect_host") or {})
    self.gw_notes = raw.get("gw_notes") or []
    targets = rescan_targets(prev, ids, neighbors)
    tk = {str(n["id"]).lower() for n in targets}
    self._lookups_prev = {k: v for k, v in (raw.get("lookups") or {}).items() if k.split("|", 1)[0] not in tk}
    if not targets:
        raise RuntimeError("Nothing to re-scan: the device has no IP address or cannot be polled.")
    names = ", ".join(n["id"] for n in targets[:6]) + (f" +{len(targets) - 6}" if len(targets) > 6 else "")
    for n in prev.get("nodes") or []:   # Netmiko driver as in the last scan (Nexus -> cisco_nxos)
        h = f"{n.get('platform') or ''} {'NX-OS' if n.get('os') == 'nxos' or n.get('driver') == 'cisco_nxos' else ''}"
        self._hints.setdefault(str(n["id"]).lower(), h)
        if n.get("ip"):
            self._hints.setdefault(n["ip"], h)
    self._rescanning = True
    self.stat["phase"] = f"Re-scanning {len(targets)} device(s)"
    self.progress(f"Re-scan of {len(targets)} device(s): {names}")
    by_host = {d["hostname"].lower(): ip for ip, d in self.devices.items()}
    old, items, all_ips = {}, [], set()
    for n in targets:
        k = str(n["id"]).lower()
        ips = list(dict.fromkeys(([self.fixed_ip(n["id"])] if self.fixed_ip(n["id"]) else []) +
                                 [n["ip"]] + list(n.get("ips") or [])))
        all_ips |= set(ips)
        ip_old = by_host.get(k)
        if ip_old is not None:
            old[k] = (ip_old, self.devices.pop(ip_old))
        items.append(((n["id"], ips), 0))
    self.errors = [e for e in self.errors if e.get("ip") not in all_ips]
    # crawl state: every other device counts as done, so its neighbours are not queued again
    self._lock = threading.Lock()
    self._done_hosts = {d["hostname"].lower() for d in self.devices.values()}
    self._queued_hosts = {str(n["id"]).lower() for n in targets}
    self._depth, self._dev_by_key, self._cut = {}, {}, set()
    self._ip_key = {}
    for ip, d in self.devices.items():
        for a in [ip] + [x for x in (d.get("interfaces_ip") or {}).values() if x]:
            self._ip_key.setdefault(a, d["hostname"].lower())
    self._seen_ips = set(self._ip_key) | all_ips
    self._max_depth = 0          # do not follow new neighbours – they show up as 'not polled'
    self._pending = 0
    self._idle = threading.Condition(self._lock)
    self._t0 = time.time()
    try:
        self._crawl_round(items)
        self._stop_if_cancelled()
        prev_nodes = {n["id"]: n for n in prev["nodes"]}
        done = {d["hostname"].lower() for d in self.devices.values()}
        failed = []
        for n in targets:
            k = str(n["id"]).lower()
            if k in done:
                d = next(d for d in self.devices.values() if d["hostname"].lower() == k)
                d["depth"] = (old.get(k, (None, {}))[1] or {}).get("depth", prev_nodes[n["id"]].get("depth", 0))
            elif k in old:
                ip_old, d = old[k]
                self.devices[ip_old] = d            # keep the last known data
                failed.append(n["id"])
        # neighbours seen for the first time are 'not polled', not 'beyond the hop limit'
        self._cut = {P.strip_domain(str(n["id"])).lower() for n in prev["nodes"]
                     if (n.get("access") or {}).get("status") in ("hop_limit", "not_listed")}
        self.stat["phase"] = "Rebuilding links and analyses"
        self.build()
        self.detect_gateways(data_dir)
        self.detect_routing_peers(data_dir)
        self.apply_overrides()
        self._apply_wlc_types(prev.get("wlc"))
    finally:
        self.close()
    when = started.isoformat(timespec="seconds")
    resc = dict(prev.get("rescanned") or {})
    ok_ids = [n["id"] for n in targets if n["id"] not in failed and str(n["id"]).lower() in
              {d["hostname"].lower() for d in self.devices.values()}]
    for i in ok_ids:
        resc[i] = when
    for n in self.nodes.values():
        if n["id"] in resc and n.get("managed"):
            n["rescanned_at"] = resc[n["id"]]
        if n["id"] in failed:
            n["rescan_failed"] = when
    self.save_raw(data_dir, prev.get("generated"))
    nok = [n["id"] for n in targets if n["id"] not in ok_ids and n["id"] not in failed]
    self.progress(f"Re-scan done: {len(ok_ids)} ok" + (f", failed (kept the previous data): {', '.join(failed)}" if failed else "")
                  + (f", not reachable: {', '.join(nok)}" if nok else ""))
    out = {k: v for k, v in prev.items() if k not in ("nodes", "links", "errors", "analysis", "positions")}
    out.update({"nodes": list(self.nodes.values()), "links": self.links, "errors": self.errors,
                "rescanned": resc, "last_rescan": {"at": when, "ids": ok_ids, "failed": failed}})
    return out


Discovery.save_raw = _save_raw
Discovery.rescan = _rescan
