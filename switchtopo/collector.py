"""Connection to the switches: SSH (Netmiko) or demo mode (text files).

Only show commands are executed – nothing is configured.
"""
import hashlib
import os
import time
import re
import logging

log = logging.getLogger(__name__)
# paramiko logs every refused/unreachable channel through the jumphost as ERROR ("Secsh channel 32 open FAILED") –
# YANT reports these per device itself (seen, not polled: refused / timeout), so they are kept out of the console
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

# a Cisco prompt: hostname (letters, digits, - _ . / : ( )) followed by > or #, alone on its line
PROMPT_RX = re.compile(r"^[\w.\-/:()]+$")
GENERIC_PROMPT = r"(?m)^[\w.\-/:()]+(\(config[^)]*\))?[>#]\s*$"


def prompt_pattern(base_prompt):
    """'DC1CORE01' -> pattern for the prompt line 'DC1CORE01#' / 'DC1CORE01>' (own line, end of the output).
    Netmiko cuts the base prompt of IOS devices to 16 characters ('BLDG1-F2-B-ACCESS01' -> 'BLDG1-F2-B-ACCES'),
    so further host name characters may follow before '#' / '>' – but no space: 'DC1CORE01 uptime is …' in the
    output of show version must not count as the prompt."""
    return r"(?m)^" + re.escape(str(base_prompt).strip()) + r"[\w.\-/:()]*[>#]\s*$"


COMMANDS = {
    "version": "show version",
    "cdp": "show cdp neighbors detail",
    "lldp": "show lldp neighbors detail",
    "etherchannel": "show etherchannel summary",
    "stp_summary": "show spanning-tree summary",
    # only the lines the parser evaluates (roughly half of the output)
    "stp_detail": "show spanning-tree detail | include executing|Bridge Identifier|We are the root|Current root|"
                  "Root port is|topology changes|from |of VLAN|Port path cost|Designated bridge|Designated port id|"
                  "BPDU: sent|portfast|Bpdu",
    "stp_log": "show logging | include SPANTREE|MACFLAP|DUPLEX|STORM|LOOP|ERR_DISABLE|HSRP|VRRP|GLBP",
    "errdisable": "show interfaces status err-disabled",
    "cpu": "show processes cpu | include CPU utilization",
    "vtp": "show vtp status",
    "vlan_brief": "show vlan brief",
    "ip_brief": "show ip interface brief",
    "ipv6_brief": "show ipv6 interface brief",     # only to tell whether IPv6 is in use (device card)
    "default_gw": "show ip default-gateway",
    "default_route": "show ip route 0.0.0.0",
    "poe": "show power inline",
    "mac_table": "show mac address-table",
    "switch": "show switch",
    "stack_ports": "show switch stack-ports summary",
    "svl": "show stackwise-virtual",
    "svl_dad": "show stackwise-virtual dual-active-detection",
    "interfaces": "show interfaces | include line protocol|address is|Last clearing|duplex|Input queue|minute input"
                  "|minute output|packets input|packets output|runts|input errors|output errors|late collision"
                  "|unknown protocol",
    "int_status": "show interfaces status",
    "trunk": "show interfaces trunk",
    "int_errors": "show interfaces counters errors",
    "ospf_int": "show ip ospf interface brief",
    "ospf_nbr": "show ip ospf neighbor",
    "eigrp_int": "show ip eigrp interfaces",
    "eigrp_nbr": "show ip eigrp neighbors",
    "bgp": "show ip bgp summary",
    "isis_nbr": "show isis neighbors",
    "clock": "show clock detail",     # clock (loop age) + NTP sync status (prefix) + time source
    "hsrp": "show standby brief",
    "hsrp_detail": "show standby | include - Group|Hello time|Authentication",
    "vrrp": "show vrrp brief",
    "glbp": "show glbp brief",
    "inconsistent": "show spanning-tree inconsistentports",
}
POE_COMMAND = "show power inline"
WLC_AP_COMMAND = "show ap summary"
MST_COMMAND = "show spanning-tree mst detail"


SLUG_MAX = 60


def slug(cmd: str) -> str:
    """File name for the output of a command. Long commands (output filters with many words) are cut after
    SLUG_MAX characters and get 8 characters of a hash of the full command: unique, and the paths stay short
    (Windows without long path support: at most 260 characters)."""
    s = slug_long(cmd)[:-4]
    if len(s) <= SLUG_MAX:
        return s + ".txt"
    return s[:SLUG_MAX].rstrip("_") + "_" + hashlib.sha1(s.encode()).hexdigest()[:8] + ".txt"


def slug_long(cmd: str) -> str:
    """The file name up to version 1.0.4 (full length): demo data and raw outputs of older scans."""
    return re.sub(r"[^a-z0-9]+", "_", cmd.lower()).strip("_") + ".txt"


def cmd_file(d, cmd):
    """Path of the saved output of cmd in folder d: the short name, else the long name of older versions."""
    p = os.path.join(d, slug(cmd))
    if not os.path.exists(p):
        old = os.path.join(d, slug_long(cmd))
        if os.path.exists(old):
            return old
    return p


PARAMIKO_HINT = ("Paramiko {v} is installed. Paramiko 5 no longer supports SHA-1 SSH algorithms "
                 "(diffie-hellman-group14-sha1, ssh-rsa). Older Cisco switches (e.g. 2960/2960X with IOS 15.x) "
                 "cannot be scanned with it. Fix: pip install \"paramiko<5\" and restart YANT.")


def paramiko_version():
    try:
        from importlib.metadata import version
        return version("paramiko")
    except Exception:          # not installed (demo) or no metadata
        return None


def paramiko_too_new(v=None):
    """True if the installed Paramiko (5 or later) cannot talk to switches that only offer SHA-1 algorithms."""
    v = v if v is not None else paramiko_version()
    try:
        return bool(v) and int(str(v).split(".")[0]) >= 5
    except ValueError:
        return False


# Reasons why a device could not be polled (key -> short text, hint)
ACCESS = {
    "auth": ("Login failed", "SSH is reachable, but username/password are rejected. Check the credentials, "
             "the local account or the switch's reachability of TACACS+/RADIUS."),
    "enable": ("Enable failed", "Login works, but the enable secret is wrong."),
    "refused": ("SSH refused", "Port 22 refuses the connection: SSH not enabled (ip ssh / crypto key), "
                "'transport input' on the VTY lines without ssh, or an access-class on the VTY lines."),
    "timeout": ("unreachable", "No response on SSH: check the route to the management IP, firewalls/ACLs in the path, "
                "a management SVI that is down or a wrong IP in CDP/LLDP."),
    "no_ip": ("no management IP", "CDP/LLDP reports no IP address – the switch probably has no IP in the "
              "management VLAN (or CDP advertises no address)."),
    "out_of_scope": ("out of scope", "The IP is outside 'Only scan these networks' and was intentionally "
                     "not polled."),
    "not_listed": ("not in IP list", "Not polled: the scan only polls the addresses in the IP list. Add the device's "
                                     "address to the list (or tick 'Also poll CDP/LLDP neighbours') to include it."),
    "hop_limit": ("hop limit", "Not polled: further away from the seed than 'Max. hops from seed' in the scan dialog. "
                  "Devices behind it are missing from the diagram."),
    "not_crawled": ("not polled", "Not polled (capability is not 'Switch' or hop limit)."),
    "dns": ("name not resolvable", "The hostname cannot be resolved via DNS."),
    "jump": ("jumphost error", "The connection to the jumphost failed: check address, credentials (password or "
             "SSH key/agent) and reachability of the jumphost."),
    "hostkey": ("jumphost host key", "The host key of the jumphost is unknown or has changed. Compare the fingerprint "
                "with the jumphost (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub) and trust it in the scan dialog."),
    "forwarding": ("forwarding denied", "The jumphost does not allow port forwarding (sshd: AllowTcpForwarding / "
                   "PermitOpen) – YANT cannot reach the switches through it."),
    "skipped": ("skipped", "Skipped by hand during the scan (Skip in the progress panel). Scan again or re-scan the "
                "device to poll it."),
    "cancelled": ("scan cancelled", "The scan was cancelled before this device was polled."),
    "closed": ("connection closed", "The device closed the SSH connection during the login: all VTY lines in use, "
               "an access-class / login block, or no common SSH algorithm."),
    "algo": ("No common SSH algorithm", "The device offers only SSH algorithms the SSH library does not support. "
             "Usually older IOS (e.g. 2960/2960X, IOS 15.x) with SHA-1 only: Paramiko 5 dropped SHA-1 – "
             "pip install \"paramiko<5\" and restart YANT. In the long run: newer SSH algorithms on the device "
             "(newer IOS)."),
    "kex": ("SSH key exchange failed", "The device offers a Diffie-Hellman group that the SSH library refuses "
            "(non-standard prime size). Update the device's SSH configuration (e.g. 'ip ssh dh min size 2048') "
            "or its firmware."),
    "ucs": ("UCS fabric interconnect", "Not polled: Cisco UCS fabric interconnects (UCS-FI) are managed via UCS Manager / "
            "Intersight and do not offer the switch CLI YANT uses. Shown from CDP/LLDP only."),
    "excluded": ("excluded by name", "Not polled: the name matches 'Do not log in to' (Scope and limits). "
                 "Shown from CDP/LLDP only."),
    "vendor": ("not a Cisco device", "Login works, but 'show version' is not from a Cisco device. YANT polls Cisco IOS, "
               "IOS-XE and NX-OS only; the device is drawn from CDP/LLDP of its Cisco neighbours."),
    "error": ("polling error", "Unexpected error – see the message for details."),
}


# ---------------------------------------------------------------- driver per device
_NXOS_RX = re.compile(r"\bN\d{1,2}K-|Nexus|NX-OS|\bNXOS\b", re.I)


def driver_for(platform="", description="", override=None):
    """Netmiko driver from the CDP/LLDP platform or description (or a fixed entry in inventory.yaml).
    Nexus/NX-OS -> cisco_nxos, everything else -> cisco_ios (also correct for IOS-XE)."""
    if override:
        return override
    if _NXOS_RX.search(f"{platform or ''} {description or ''}"):
        return "cisco_nxos"
    return "cisco_ios"


class SessionError(Exception):
    def __init__(self, msg, reason="error"):
        super().__init__(msg)
        self.reason = reason


def classify(exc) -> str:
    """Netmiko/Paramiko/socket error -> reason key from ACCESS."""
    name = exc.__class__.__name__
    text = str(exc).lower()
    if "Authentication" in name or "authentication failed" in text or "auth" in name.lower():
        return "auth"
    if "refused" in text or isinstance(exc, ConnectionRefusedError):
        return "refused"
    if "enable" in text and ("fail" in text or "unable" in text):
        return "enable"
    if "no acceptable" in text or "incompatible ssh" in text or "no matching" in text and "algorithm" in text:
        return "algo"
    if "p must be exactly" in text or "group exchange" in text or "kex" in text and "fail" in text:
        return "kex"
    if isinstance(exc, EOFError) or "EOFError" in name or "connection closed" in text or "reset by peer" in text:
        return "closed"
    if "Timeout" in name or "timed out" in text or "no route" in text or "unreachable" in text \
            or isinstance(exc, (TimeoutError,)):
        return "timeout"
    return "error"


def probe_ssh(host, port=22, timeout=4):
    """Quick TCP test: 'refused' (port closed), 'timeout' (no answer) or None (port open)."""
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return None
    except ConnectionRefusedError:
        return "refused"
    except (socket.timeout, TimeoutError):
        return "timeout"
    except OSError as e:
        return "timeout" if "unreachable" in str(e).lower() or "no route" in str(e).lower() else None


def host_key_fingerprint(key) -> str:
    """OpenSSH-style fingerprint 'SHA256:…' of a Paramiko key."""
    import base64
    import hashlib
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class HostKeyError(Exception):
    def __init__(self, msg, hostname, key_type, fingerprint, changed=False):
        super().__init__(msg)
        self.hostname, self.key_type, self.fingerprint, self.changed = hostname, key_type, fingerprint, changed


class Jumphost:
    """One SSH connection to the jumphost; every switch gets its own TCP channel through it (direct-tcpip,
    like 'ssh -J'). The SSH session to the switch runs inside this channel and stays end-to-end encrypted –
    the jumphost only forwards bytes and never sees the switch credentials.

    Host key: verified against the system known_hosts and YANT's own known_hosts file. An unknown key
    is only accepted if its fingerprint was confirmed explicitly ('trust'); it is then stored. A changed key
    is always rejected."""

    def __init__(self, host, port=22, username=None, password=None, key_file=None, known_hosts=None,
                 trust=None, timeout=10):
        self.host, self.port = host, int(port or 22)
        self.username, self.password, self.key_file = username, password or None, key_file or None
        self.known_hosts, self.trust, self.timeout = known_hosts, trust, timeout
        self.client = None
        self.error = None            # cached connection error: do not retry for every switch
        self.fingerprint = None
        self._lock = __import__("threading").Lock()

    @classmethod
    def from_inventory(cls, inv, passwords, data_dir=None):
        j = inv.get("jumphost")
        if not j:
            return None
        if isinstance(j, str):
            j = {"host": j}
        host = str(j.get("host") or "").strip()
        if not host:
            return None
        port = j.get("port") or 22
        if ":" in host and host.count(":") == 1:
            host, port = host.split(":")
        pw = passwords.get("jumphost") or os.environ.get(j.get("password_env") or "", "") or None
        return cls(host, port, username=j.get("username"), password=pw, key_file=j.get("key_file"),
                   known_hosts=os.path.join(data_dir, "known_hosts") if data_dir else None,
                   trust=passwords.get("jumphost:trust"), timeout=float(inv.get("timeout", 20)))

    def label(self):
        return f"{self.host}" + (f":{self.port}" if self.port != 22 else "")

    def _connect(self):
        try:
            import paramiko
        except ImportError as e:
            raise SessionError("Paramiko/Netmiko is not installed: pip install -r requirements.txt", "error") from e
        jump = self

        class Policy(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                fp = host_key_fingerprint(key)
                jump.fingerprint = fp
                if jump.trust and jump.trust == fp:
                    client.get_host_keys().add(hostname, key.get_name(), key)
                    jump._store_key(hostname, key)
                    return
                raise HostKeyError(f"jumphost {jump.label()}: unknown host key {key.get_name()} {fp}",
                                   hostname, key.get_name(), fp)

        c = paramiko.SSHClient()
        try:
            c.load_system_host_keys()
        except (OSError, IOError):
            pass
        if self.known_hosts and os.path.exists(self.known_hosts):
            c.get_host_keys().load(self.known_hosts)
        c.set_missing_host_key_policy(Policy())
        try:
            c.connect(self.host, port=self.port, username=self.username, password=self.password,
                      key_filename=os.path.expanduser(self.key_file) if self.key_file else None,
                      allow_agent=True, look_for_keys=True, timeout=self.timeout,
                      banner_timeout=self.timeout, auth_timeout=self.timeout)
        except HostKeyError as e:
            raise SessionError(str(e), "hostkey") from e
        except paramiko.BadHostKeyException as e:
            self.fingerprint = host_key_fingerprint(e.key)
            raise SessionError(f"jumphost {self.label()}: HOST KEY HAS CHANGED ({e.key.get_name()} "
                               f"{self.fingerprint}) – connection refused, possible man-in-the-middle", "hostkey") from e
        except paramiko.AuthenticationException as e:
            raise SessionError(f"jumphost {self.label()}: login failed ({e})", "jump") from e
        except Exception as e:
            r = classify(e)
            raise SessionError(f"jumphost {self.label()}: {ACCESS[r][0] if r != 'error' else 'connection failed'} "
                               f"({e.__class__.__name__}: {str(e).splitlines()[0][:160] if str(e) else ''})", "jump") from e
        t = c.get_transport()
        if t is not None:
            t.set_keepalive(30)
        return c

    def _store_key(self, hostname, key):
        if not self.known_hosts:
            return
        try:
            os.makedirs(os.path.dirname(self.known_hosts) or ".", exist_ok=True)
            with open(self.known_hosts, "a", encoding="utf-8") as f:
                f.write(f"{hostname} {key.get_name()} {key.get_base64()}\n")
        except OSError as e:
            log.warning("could not store the jumphost host key: %s", e)

    def connect(self):
        """Connect once (thread-safe); a failure is cached so that the scan does not retry for every switch."""
        with self._lock:
            if self.error is not None:
                raise self.error
            t = self.client.get_transport() if self.client else None
            if t is None or not t.is_active():
                try:
                    self.client = self._connect()
                except SessionError as e:
                    self.error = e
                    raise
            return self.client

    def open(self, host, port=22, timeout=None):
        """TCP channel to host:port through the jumphost -> socket-like object for Netmiko/Paramiko."""
        import time as _t
        client = self.connect()
        t0 = _t.time()
        try:
            return client.get_transport().open_channel("direct-tcpip", (host, int(port)), ("127.0.0.1", 0),
                                                       timeout=timeout or self.timeout)
        except Exception as e:
            code = getattr(e, "code", None)
            if code == 1:     # SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
                raise SessionError(f"{host}: jumphost {self.label()} does not allow port forwarding", "forwarding") from e
            # the jumphost reports only 'connect failed'; a fast answer is a closed port, a slow one a timeout
            quick = _t.time() - t0 < 1.5 and code == 2
            r = "refused" if quick else "timeout"
            raise SessionError(f"{host}: {ACCESS[r][0]} (via jumphost {self.label()})", r) from e

    def probe(self, host, port=22, timeout=3):
        """Same as probe_ssh, but through the jumphost."""
        try:
            ch = self.open(host, port, timeout=timeout)
        except SessionError as e:
            if e.reason in ("refused", "timeout"):
                return e.reason
            raise
        try:
            ch.close()
        except Exception:
            pass
        return None

    def close(self):
        with self._lock:
            try:
                if self.client:
                    self.client.close()
            except Exception:
                pass
            self.client = None


class SSHSession:
    """SSH via Netmiko. Netmiko is imported here only, so that demo mode
    works without Netmiko."""

    def __init__(self, host, username, password, secret=None, device_type="cisco_ios", timeout=20,
                 raw_dir=None, jump=None, open_timeout=None, log_dir=None):
        self.host = host
        self.log_dir = log_dir                 # Netmiko session log (logs.py); passwords are masked by Netmiko
        self.device_type = device_type
        self.params = dict(device_type=device_type, host=host, username=username, password=password,
                           secret=secret or "", timeout=timeout, conn_timeout=timeout, fast_cli=True)
        self.conn = None
        self.raw_dir = raw_dir
        self.jump = jump                       # Jumphost or None
        self.open_timeout = open_timeout or timeout

    def __enter__(self):
        try:
            from netmiko import ConnectHandler
        except ImportError as e:
            raise SessionError("Netmiko is not installed: pip install -r requirements.txt", "error") from e
        params = dict(self.params)
        if self.jump is not None:
            # TCP channel through the jumphost (like ssh -J); SSH to the switch remains end-to-end encrypted
            params["sock"] = self.jump.open(self.host, 22, timeout=self.open_timeout)
        if self.log_dir:
            try:
                from .logs import session_log
                params["session_log"] = session_log(self.log_dir, self.host)
                params["session_log_file_mode"] = "append"
            except OSError as e:
                log.warning("%s: no session log (%s)", self.host, e)
        try:
            self.conn = ConnectHandler(**params)
        except Exception as e:  # Netmiko raises various exception types
            r = classify(e)
            if r in ("timeout", "error") and self.jump is None:
                r = probe_ssh(self.host, self.params.get("port", 22)) or r
            first = (str(e).strip().splitlines() or [""])[0][:160]     # EOFError etc. have an empty message
            raise SessionError(f"{self.host}: {ACCESS[r][0]} ({e.__class__.__name__}{': ' + first if first else ''})",
                               r) from e
        if self.params["secret"]:
            try:
                self.conn.enable()
            except Exception as e:
                raise SessionError(f"{self.host}: enable failed ({e})", "enable") from e
        self._check_prompt()
        return self

    expect = None      # own prompt pattern when Netmiko detected a wrong one
    prompt_rx = None   # the prompt from the login, as its own line: what every command waits for

    def _check_prompt(self):
        """Netmiko waits for the prompt it saw at login. Some devices send control characters right after the
        login (a NUL byte shows as '^@'); then the 'prompt' is wrong and every later command fails with
        "Pattern not detected: '\\^@'". Detect the prompt once more; if it is still not a hostname, wait for
        any Cisco prompt instead."""
        self.expect = self.prompt_rx = None
        bp = getattr(self.conn, "base_prompt", None)
        if bp is not None and PROMPT_RX.match(str(bp)):
            self.prompt_rx = prompt_pattern(bp)
            return
        if bp is None:
            return
        bp = str(bp)
        log.info("%s: unusual prompt %r after login – detecting it again", self.host, bp)
        try:
            self.conn.clear_buffer()
            bp = str(self.conn.set_base_prompt() or "")
        except Exception:
            bp = ""
        if PROMPT_RX.match(bp):
            self.prompt_rx = prompt_pattern(bp)
        else:
            self.expect = GENERIC_PROMPT

    def _wait_for(self):
        """Pattern for send_command. Without it Netmiko sends an Enter before every command and takes the last
        line it reads as the prompt (find_prompt) – a stray '^@' or a log message then becomes the 'prompt' and
        the command waits until its timeout. The fixed pattern also needs '#'/'>' at the end of its own line,
        so the host name inside the output (e.g. 'DC1CORE01 uptime is …') does not end the read early."""
        p = self.expect or self.prompt_rx
        return {"expect_string": p} if p else {}

    broken = False
    reconnects = 0

    def _reconnect(self):
        """New SSH session after a broken one (see run)."""
        log.warning("%s: session out of sync – logging in again", self.host)
        self.__exit__()
        self.conn = None
        self.broken = False
        self.reconnects += 1
        try:
            self.__enter__()
        except SessionError as e:
            log.warning("%s: new login failed: %s", self.host, e)
            self.broken = True
            raise

    def __exit__(self, *a):
        try:
            if self.conn:
                self.conn.disconnect()
        except Exception:
            pass

    def alive(self):
        """Still connected? (the switch may have closed an idle session: exec-timeout)
        Checked on the SSH channel only, without sending anything: Netmiko's is_alive() writes a NUL byte, which
        the switch echoes as '^@' – the next command then took '^@' for the prompt and failed after 90 s."""
        if self.broken or not self.conn:
            return False
        try:
            ch = self.conn.remote_conn
            t = getattr(ch, "transport", None)
            return bool(t is not None and t.is_active() and not ch.closed and not ch.exit_status_ready())
        except Exception:
            return False

    def prompt_hostname(self):
        try:
            return self.conn.find_prompt().rstrip("#>").strip()
        except Exception:
            return None

    def run(self, cmd: str) -> str:
        if self.broken:
            self._reconnect()
        try:
            try:
                out = self.conn.send_command(cmd, read_timeout=90, **self._wait_for())
            except Exception as e:
                bp0 = getattr(self.conn, "base_prompt", None)
                if "Pattern not detected" not in str(e) or self.expect or bp0 is None or PROMPT_RX.match(str(bp0)):
                    raise       # a real timeout with a normal prompt: log in again (below)
                # wrong prompt (see _check_prompt): once more with the prompt detected again / any Cisco prompt
                log.info("%s: prompt not found for '%s' – detecting the prompt again", self.host, cmd)
                try:
                    self.conn.clear_buffer()
                    bp = str(self.conn.set_base_prompt() or "")
                except Exception:
                    bp = ""
                if PROMPT_RX.match(bp):
                    self.prompt_rx = prompt_pattern(bp)
                else:
                    self.expect = GENERIC_PROMPT
                out = self.conn.send_command(cmd, read_timeout=90, **self._wait_for())
            out = out.replace("\x00", "")   # NUL bytes sent by the switch
        except Exception as e:
            log.warning("%s: '%s' failed: %s", self.host, cmd, e)
            out = f"% Error: {e}"
            # after a timeout the channel is in an unknown state (the switch may still be sending, or the CLI waits
            # for more input) – all further outputs would be wrong. Log in again before the next command.
            self.broken = True
        if self.raw_dir:
            try:       # only a copy for troubleshooting: a failure here must not stop the poll of the device
                d = os.path.join(self.raw_dir, self.host)
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, slug(cmd)), "w", encoding="utf-8") as f:
                    f.write(out)
            except OSError as e:
                log.warning("%s: raw output of '%s' not saved: %s", self.host, cmd, e)
        return out


    def stream(self, cmd, seconds, stop=lambda: False):
        """Run a long command and yield its output while it arrives (traceroute). Ends at the prompt, after
        'seconds' or as soon as stop() is true – then Ctrl+Shift+6 is sent and the session is not used any more."""
        if self.broken:
            self._reconnect()
        conn = self.conn
        conn.clear_buffer()
        conn.write_channel(cmd + "\n")
        prompt = re.compile(self.expect or self.prompt_rx or GENERIC_PROMPT)
        buf, echo, end = "", False, time.time() + seconds
        while True:
            part = conn.read_channel().replace("\x00", "")
            if part:
                buf += part
                if echo:
                    yield part
                elif "\n" in buf:                  # the first line is the echo of the command
                    echo, buf = True, buf.split("\n", 1)[1]
                    if buf:
                        yield buf
                tail = buf.replace("\r", "").rsplit("\n", 1)[-1]
                if echo and tail.strip() and prompt.search(tail):
                    return
            if stop() or time.time() > end:
                self.broken = True
                try:
                    conn.write_channel("\x1e")
                except Exception:
                    pass
                return
            if not part:
                time.sleep(0.15)


class DemoSession:
    """Reads prepared CLI output from demo/devices/<ip>/<command>.txt"""

    def __init__(self, host, demo_dir, username=None, **_):
        self.host = host
        self.username = username
        self.dir = os.path.join(demo_dir, "devices", host)

    # Optional: simulated latency (seconds per command, login 6x), e.g. SWITCHTOPO_DEMO_LATENCY=0.05
    LATENCY = float(os.environ.get("SWITCHTOPO_DEMO_LATENCY", "0") or 0)

    logins = 0    # demo/tests: number of logins

    def alive(self):
        return True

    def __enter__(self):
        DemoSession.logins += 1
        if self.LATENCY:
            time.sleep(self.LATENCY * 6)
        if not os.path.isdir(self.dir):
            raise SessionError(f"{self.host}: unreachable (timeout, no demo data)", "timeout")
        p = os.path.join(self.dir, "_fail.txt")
        if os.path.exists(p):
            # Simulated error: "<reason> [username that works]"
            with open(p, encoding="utf-8") as f:
                parts = f.read().split()
            if not (len(parts) > 1 and self.username == parts[1]):
                raise SessionError(f"{self.host}: {ACCESS[parts[0]][0]} (simulated)", parts[0])
        return self

    def __exit__(self, *a):
        pass

    def prompt_hostname(self):
        p = os.path.join(self.dir, "_hostname.txt")
        if os.path.exists(p):
            return open(p, encoding="utf-8").read().strip()
        return None

    _calls = {}   # demo: counts calls per device/command to return variant '#2' on repetition

    def run(self, cmd: str) -> str:
        out = self._run(cmd)
        if self.LATENCY:   # large outputs take longer – as on real switches
            time.sleep(self.LATENCY * (1 + out.count("\n") / 25))
        return out

    STREAM_DELAY = 0.45      # seconds per line of stream()

    def stream(self, cmd, seconds, stop=lambda: False):
        """Traceroute: demo file of 'traceroute 8.8.8.8' (other targets: same way); without a file nothing answers."""
        target = (re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", cmd) or ["8.8.8.8"])[0]
        vrf = re.search(r"\bvrf (\S+)", cmd)
        p = cmd_file(self.dir, f"traceroute vrf {vrf.group(1)} 8.8.8.8" if vrf else "traceroute 8.8.8.8")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                lines = f.read().replace("8.8.8.8", target).splitlines(True)
        else:
            lines = [f"Tracing the route to {target}\n"] + [f"{i:3}  *\n" for i in range(1, 16)]
        for x in lines:
            time.sleep(self.STREAM_DELAY)
            yield x
            if stop():
                return

    def _run(self, cmd: str) -> str:
        # Output filter as on the switch: derive '<command> | include|exclude <regex>' from the full output
        # if there is no separate demo file for the filtered command
        m = re.match(r"^(.*?)\s+\|\s+(include|exclude)\s+(.+)$", cmd)
        if m and not os.path.exists(cmd_file(self.dir, cmd)):
            full = self._run(m.group(1))
            if full.lstrip().startswith("%") or "Invalid input" in full:
                return full
            from .parsers import ios_regex
            rx = ios_regex(m.group(3))
            keep = (lambda l: rx.search(l)) if m.group(2) == "include" else (lambda l: not rx.search(l))
            return "".join(l for l in full.splitlines(True) if keep(l))
        key = (self.dir, cmd)
        DemoSession._calls[key] = DemoSession._calls.get(key, 0) + 1
        p = cmd_file(self.dir, cmd)
        for n in range(DemoSession._calls[key], 1, -1):   # highest existing variant <= call number
            alt = cmd_file(self.dir, f"{cmd}#{n}")
            if os.path.exists(alt):
                p = alt
                break
        if not os.path.exists(p):
            return "                ^\n% Invalid input detected at '^' marker.\n"
        with open(p, encoding="utf-8") as f:
            return f.read()
