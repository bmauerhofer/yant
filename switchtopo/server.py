"""Small web server (Python standard library only) for the web UI and API.

By default reachable on 127.0.0.1 only.
"""
import json
import logging
import math
import os
import re
import tempfile
import threading
import datetime
import gzip
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from . import __version__, logs
from . import configs as cfg_mod
from . import internet as inet_mod
from . import export_cml, export_drawio
from . import scope as scope_mod
from . import routing as routing_mod
from . import locate as locate_mod
from . import update as update_mod
from . import securecrt as crt_mod
from . import profiles as prf_mod
from . import share as share_mod
from .store import WRITE_LOCK, update_inventory
from .discovery import Discovery

log = logging.getLogger(__name__)
WEB = os.path.join(os.path.dirname(__file__), "web")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png"}


def host_allowed(host_header):
    """DNS rebinding: a foreign web page may point its own name at 127.0.0.1 and then reads and writes as if it were
    the UI. Accepted are only Host headers that no foreign page can take over: localhost, an IP address, this
    computer's own name."""
    import ipaddress
    import socket
    h = (host_header or "").strip().lower()
    if not h:
        return True                                  # HTTP/1.0 without Host: not from a browser
    if h.startswith("["):
        h = h[1:h.find("]")] if "]" in h else h[1:]
    elif h.count(":") == 1:
        h = h.rsplit(":", 1)[0]
    h = h.rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    try:
        own = {socket.gethostname().lower(), socket.getfqdn().lower()}
    except OSError:
        own = set()
    return h in own


def alt_layout(alt):
    """Checked copy of the arrangements of the displays Blocks and Tree:
    {"blocks": {"box": {block: {x, y, w, h}}, "member": {device: head switch of its block}, "free": {device: {x, y}}, "order": {block: [device, …]}, "inet": {device: {x, y}}},
     "tree": {"x": {device: x}, "inet": {…}}}. Raises for anything that is not a finite number / a list of names."""
    def num(v):
        f = float(v)
        if not math.isfinite(f):
            raise ValueError("not finite")
        return f

    def places(d):
        return {str(k): {a: num(v[a]) for a in ("x", "y", "w", "h") if a in "xy" or a in v} for k, v in (d or {}).items()}
    alt = alt or {}
    b, t = alt.get("blocks") or {}, alt.get("tree") or {}
    order = {}
    for k, v in (b.get("order") or {}).items():
        if not isinstance(v, list):
            raise ValueError("order: no list")
        order[str(k)] = [str(i) for i in v]
    return {"blocks": {"box": places(b.get("box")), "free": places(b.get("free")), "order": order, "inet": places(b.get("inet")),
                       "member": {str(k): str(v) for k, v in (b.get("member") or {}).items()}},
            "tree": {"x": {str(k): num(v) for k, v in (t.get("x") or {}).items()}, "inet": places(t.get("inet"))}}


class BadRequest(Exception):
    """Invalid request from the client -> 400 with this message."""


class ScanJob:
    """One scan or re-scan at a time; the UI polls the status (log, live progress)."""

    def __init__(self):
        self.running = False
        self.log = []
        self.error = None
        self.finished = None
        self.kind = None
        self.started = None
        self.disc = None
        self.phase = None
        self.cancelled = False
        # one job that changes the saved data at a time: scan, re-scan, PoE refresh, archive / restore
        # (two requests at once – double click, second tab – must not both start, nor save over each other)
        self._busy = threading.Lock()
        self.busy_with = None

    def hold(self, what):
        """Reserve the data for a short job in the request thread (PoE refresh, archive); False if busy."""
        if not self._busy.acquire(blocking=False):
            return False
        self.busy_with = what
        return True

    def release(self):
        self.busy_with = None
        self._busy.release()

    def busy_text(self):
        if self.running:
            return "A scan is already running – wait until it is done or stop it."
        return f"{self.busy_with or 'Another job'} is running – try again in a moment."

    def status(self):
        from .discovery import progress_snapshot
        p = progress_snapshot(self.disc) if self.disc is not None else None
        if p is not None and self.phase:
            p["phase"] = self.phase
        if p is not None and p.get("cancelling") and self.running:
            p["phase"] = ("Stopping – wrong credentials" if getattr(self.disc, "aborted", None)
                          else "Cancelling – waiting for running commands")
        return {"running": self.running, "log": self.log[-200:], "error": self.error, "finished": self.finished,
                "kind": self.kind, "started": self.started, "cancelled": self.cancelled,
                "elapsed": round((datetime.datetime.now() - datetime.datetime.fromisoformat(self.started)).total_seconds())
                if self.started and self.running else None, "progress": p}

    def _begin(self, kind):
        """Reserve the data for a scan; released by _end() when the scan thread finishes."""
        if not self._busy.acquire(blocking=False):
            return False
        self.busy_with = "A scan"
        self.running, self.log, self.error, self.kind, self.phase = True, [], None, kind, None
        self.cancelled, self.disc = False, None
        self.started = datetime.datetime.now().isoformat(timespec="seconds")
        return True

    def _end(self):
        self.running = False
        self.finished = datetime.datetime.now().isoformat(timespec="seconds")
        self.release()

    def _spawn(self, work):
        try:
            threading.Thread(target=work, daemon=True).start()
        except BaseException:
            self._end()
            raise

    def cancel(self):
        """Stop the running scan / re-scan: nothing is saved, the previous data stays."""
        if not self.running or self.disc is None:
            return False
        self.disc.cancel()
        return True

    def skip(self, ip):
        if not self.running or self.disc is None or not ip:
            return False
        return self.disc.skip(ip)

    def _progress(self, msg):
        """Scan log: in the UI (scan card) and in data/yant.log."""
        self.log.append(msg)
        log.info("%s", msg)

    def _failed(self, e, what):
        from .discovery import ScanAborted, ScanCancelled
        if isinstance(e, ScanCancelled):
            self.cancelled = True
            self.error = "Scan cancelled – the previous data is unchanged."
            self.log.append(self.error)
            log.info("%s", self.error)
            return
        if isinstance(e, ScanAborted):         # stopped by YANT (wrong credentials): expected, no traceback
            self.error = str(e)
            log.warning("%s stopped: %s", what, e)
            return
        log.exception("%s failed", what)
        self.error = str(e)
        self.log.append(f"Error: {e}")

    def start_rescan(self, store, inv, passwords, demo_dir, ids, neighbors=False):
        if not self._begin("rescan"):
            return False

        def work():
            try:
                prev = store.topology()
                log.info("Re-scan of %s started (YANT v%s)", ", ".join(map(str, ids)), __version__)
                d = self.disc = Discovery(inv, passwords, demo_dir=demo_dir, progress=self._progress,
                                          data_dir=store.data_dir, log_dir=_session_logs(store))
                topo = d.rescan(store.data_dir, prev, ids, neighbors)
                self.phase = "Analysis & saving"
                store.save_topology(topo, history=False)
            except Exception as e:
                self._failed(e, "Re-scan")
            finally:
                self._end()

        self._spawn(work)
        return True

    def start(self, store, inv, passwords, demo_dir, raw_dir, previous=None, archive=None):
        """archive: name under which the current map is archived – only once the scan has succeeded, right before its
        result is saved. If the scan fails or is stopped, the current map stays."""
        if not self._begin("quick" if previous else "full"):
            return False

        def work():
            try:
                log.info("%s scan started (YANT v%s)", "Quick" if previous else "Full", __version__)
                d = self.disc = Discovery(inv, passwords, demo_dir=demo_dir, raw_dir=raw_dir, progress=self._progress,
                                          previous=previous, data_dir=store.data_dir, log_dir=_session_logs(store))

                def before_save():
                    if archive and store.has_data():
                        self._progress(f"Archiving the previous network map as “{archive}” …")
                        store.archive(archive)
                topo = d.run(store.data_dir, before_save)
                if not any(n.get("managed") for n in topo["nodes"]):
                    why = "; ".join(f"{e['ip']}: {e['error']}" for e in topo["errors"][:3])
                    raise RuntimeError("No switch reachable" + (f" – {why}" if why else
                                       " – check hostname, credentials and reachability."))
                self.phase = "Analysis & saving"
                store.save_topology(topo)
                self._progress(f"Done: {len(topo['nodes'])} devices, {len(topo['links'])} links.")
            except Exception as e:
                self._failed(e, "Scan")
            finally:
                self._end()

        self._spawn(work)
        return True


def _session_logs(store):
    """Folder of the Netmiko session logs; the oldest are deleted when all of them get too large."""
    d = logs.session_dir(store.data_dir)
    n = logs.prune_sessions(d)
    if n:
        log.info("Session logs: %d old file(s) deleted (size limit)", n)
    return d


def refresh_poe(store, inv, pw, demo_dir):
    """Only 'show power inline' on all known switches – fast, without a new discovery."""
    from concurrent.futures import ThreadPoolExecutor
    from . import parsers as P
    from .collector import POE_COMMAND, SessionError
    topo = store.topology()
    if topo is None:
        return {"error": "No topology yet – run a scan first."}
    d = Discovery(inv, pw, demo_dir=demo_dir, data_dir=store.data_dir)
    # Nexus switches have no PoE
    nodes = [n for n in topo["nodes"] if n.get("managed") and n.get("ip") and n.get("os") != "nxos"]

    def one(n):
        try:
            with d.session(n["ip"], n["id"]) as s:
                return n, P.parse_power_inline(s.run(POE_COMMAND)), None
        except SessionError as e:
            return n, None, str(e)
        except Exception as e:
            return n, None, f"{e.__class__.__name__}: {e}"

    errors, ok = [], 0
    try:
        with ThreadPoolExecutor(max_workers=8) as ex:
            for n, poe, err in ex.map(one, nodes):
                if err:
                    errors.append({"ip": n["ip"], "error": err})
                else:
                    n["poe"] = poe
                    ok += 1
    finally:
        d.close()
    if ok:
        topo["poe_updated"] = datetime.datetime.now().isoformat(timespec="seconds")
        store.save_topology(topo, relayout=False)
    return {"updated": ok, "errors": errors}


def make_handler(store, demo_dir=None, raw_dir=None):
    job = ScanJob()
    cfg_jobs = cfg_mod.Jobs()
    inet_jobs = inet_mod.Jobs()
    session_creds = {}   # credentials of the last scan – in memory only, never on disk
    session_extra = {}   # per-device credentials (IP -> user/pw) – in memory only
    topo_cache = {"lock": threading.Lock()}   # last /api/topology answer and the file state it was made from
    ep_cache = {"lock": threading.Lock()}     # endpoint search index and the file state it was made from

    def endpoint_index():
        with ep_cache["lock"]:
            key = store.state_key()
            if key is not None and ep_cache.get("key") == key:
                return ep_cache["ix"]
            topo = store.topology()
            if topo is None:
                return None
            ix = locate_mod.build(topo, store.data_dir)
            ep_cache.update(key=key, ix=ix)
            return ix

    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

        def _send(self, code, body, ctype="application/json; charset=utf-8", headers=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body, ensure_ascii=False)
            if isinstance(body, str):
                body = body.encode("utf-8")
            gz = (len(body) > 2048 and "gzip" in (self.headers.get("Accept-Encoding") or "")
                  and (ctype.startswith(("application/json", "text/", "application/javascript", "image/svg")))
                  and not (headers or {}).get("Content-Encoding"))
            raw_len = len(body)      # size before compression: the browser counts unpacked bytes (% in the busy bar)
            if gz:       # the topology of a large network is many MB as JSON – about 90 % less over VPN / RDP
                body = gzip.compress(body, compresslevel=5)
            self._sent = True
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if gz:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Body-Length", str(raw_len))
            self.send_header("Cache-Control", "no-store")
            # clickjacking: no other page may show YANT in a frame and steer clicks (wipe, scan with the saved password)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _creds(self, body):
            """Credentials for an on-demand job (PoE refresh, running config): password from the request, from the
            last scan (memory) or from the environment. None -> the UI has to ask for the password."""
            if body.get("password") or demo_dir:
                inv, pw = _scan_params(store, body, demo_dir)
                session_creds.update(inv=inv, pw=pw)
                return inv, pw
            if session_creds:
                # credentials of the last scan, but the current device entries (fixed login IPs saved since then)
                inv = dict(session_creds["inv"])
                try:
                    devs = store.inventory().get("devices")
                except Exception:
                    devs = inv.get("devices")
                if devs:
                    inv["devices"] = devs
                else:
                    inv.pop("devices", None)
                return inv, session_creds["pw"]
            try:
                return _scan_params(store, {}, demo_dir)
            except ValueError:
                return None

        def _attach(self, name, data, ctype):
            self._send(200, data, ctype, {"Content-Disposition": f'attachment; filename="{name}"'})

        def _json(self):
            """Request body as a JSON object; anything else is a client error (400), not a crashed request."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
            except (ValueError, UnicodeDecodeError) as e:
                raise BadRequest(f"Invalid request body: {e}") from None
            if not isinstance(body, dict):
                raise BadRequest("Invalid request body: a JSON object is expected.")
            return body

        def _guarded(self, fn):
            """Every request gets an answer: a client error as 400, an unexpected error as 500 with its message
            (shown in the UI) instead of a dropped connection."""
            self._sent = False
            if not host_allowed(self.headers.get("Host")):
                log.warning("Request with foreign Host header refused: %s", self.headers.get("Host"))
                try:
                    self._send(421, {"error": "Unknown host name – open YANT via http://127.0.0.1:<port>/"})
                except OSError:
                    pass
                return
            try:
                fn()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass                                   # the browser went away (reload, closed tab)
            except BadRequest as e:
                if not self._sent:
                    self._send(400, {"error": str(e)})
            except Exception as e:
                log.exception("%s %s failed", self.command, self.path.split("?")[0])
                if not self._sent:
                    try:
                        self._send(500, {"error": f"Internal error: {type(e).__name__}: {e}"})
                    except OSError:
                        pass

        def do_GET(self):
            self._guarded(self._get)

        def do_POST(self):
            self._guarded(self._post)

        def _foreign(self):
            """Request from another web page (CSRF)? Only the own UI may change anything: JSON body (a foreign page
            cannot send it without a CORS preflight that this server never allows) and, if the browser sends it,
            an Origin that matches the Host."""
            ctype = (self.headers.get("Content-Type") or "").lower()
            upload = (urlparse(self.path).path == "/api/archive/import" and ctype.startswith("application/octet-stream")
                      and self.headers.get("X-YANT-Upload") == "1")   # a custom header also needs a CORS preflight
            if not ctype.startswith("application/json") and not upload:
                return True
            if (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
                return True
            origin = self.headers.get("Origin")
            return bool(origin) and origin != "null" and urlparse(origin).netloc != (self.headers.get("Host") or "")

        def _get(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/", "/index.html"):
                return self._file("index.html")
            if u.path.startswith("/static/"):
                return self._file(u.path[len("/static/"):])
            if u.path == "/api/topology":
                # the analysis of a large network takes seconds: the answer is kept as long as no file it is
                # made of has changed (scan, layout, override, inventory, acknowledgement …)
                with topo_cache["lock"]:
                    key = store.state_key()
                    if key is not None and topo_cache.get("key") == key:
                        return self._send(200, topo_cache["body"])
                    try:
                        full = store.full()
                    except Exception as e:      # analysis bug: show it in the UI instead of an empty plan
                        log.exception("Analysis failed")
                        return self._send(500, {"error": f"Analysis failed: {type(e).__name__}: {e}"})
                    if full is None:
                        topo_cache.pop("key", None)
                        return self._send(404, {"error": "No topology yet. Please click 'Rescan'."})
                    full["demo"] = bool(demo_dir)
                    full["fixed_ips"] = _fixed_ips(store.inventory())
                    full["nodes"] = [routing_mod.strip_for_ui(n) for n in full["nodes"]]   # routing tables on demand
                    body = json.dumps(full, ensure_ascii=False).encode("utf-8")
                    topo_cache.update(key=store.state_key(), body=body)   # after full(): it may save the layout
                return self._send(200, body)
            if u.path in ("/api/securecrt/preview", "/api/securecrt.xml", "/api/securecrt.csv"):
                # SecureCRT sessions of the polled devices (securecrt.py) – no passwords
                full = store.full()
                if full is None:
                    return self._send(404, {"error": "No topology yet"})
                opts = crt_mod.options(q)
                if u.path.endswith("/preview"):
                    return self._send(200, crt_mod.preview(full, opts))
                sess = crt_mod.sessions(full, opts)["sessions"]
                stamp = (full.get("generated") or "")[:16].replace("T", "_").replace(":", "")
                if u.path.endswith(".csv"):
                    return self._attach(f"securecrt_{stamp}.csv", crt_mod.to_csv(sess), "text/csv; charset=utf-8")
                return self._attach(f"securecrt_{stamp}.xml", crt_mod.to_xml(sess), "application/xml")
            if u.path in ("/api/inventory.csv", "/api/inventory.xlsx"):
                full = store.full()
                if full is None:
                    return self._send(404, {"error": "No topology yet"})
                ids = [x for x in ((parse_qs(u.query).get("ids") or [""])[0]).split(",") if x]
                header, rows = _inventory_table(full, ids)
                stamp = (full.get("generated") or "")[:16].replace("T", "_").replace(":", "")
                if u.path.endswith(".csv"):
                    import csv
                    import io
                    buf = io.StringIO()
                    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
                    w.writerow(header)
                    w.writerows(rows)
                    return self._attach(f"inventory_{stamp}.csv", "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8")
                from .xlsx import workbook
                return self._attach(f"inventory_{stamp}.xlsx", workbook(header, rows),
                                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            if u.path in ("/api/endpoints/search", "/api/endpoints.csv", "/api/endpoints.xlsx"):
                ix = endpoint_index()
                if ix is None:
                    return self._send(404, {"error": "No topology yet"})
                if u.path == "/api/endpoints/search":
                    try:
                        limit = max(1, min(500, int(q.get("limit") or 50)))
                    except ValueError:
                        limit = 50
                    res = locate_mod.search(ix, q.get("q", ""), limit)
                    return self._send(200, dict(res, arp=ix["arp"], generated=ix["generated"], count=len(ix["items"])))
                header, rows = locate_mod.csv_rows(ix)
                stamp = (ix.get("generated") or "")[:16].replace("T", "_").replace(":", "")
                if u.path.endswith(".csv"):
                    import csv
                    import io
                    buf = io.StringIO()
                    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
                    w.writerow(header)
                    w.writerows(rows)
                    return self._attach(f"endpoints_{stamp}.csv", "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8")
                from .xlsx import workbook
                return self._attach(f"endpoints_{stamp}.xlsx", workbook(header, rows),
                                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            if u.path == "/api/routing/path":
                topo = store.topology()
                if topo is None:
                    return self._send(404, {"error": "no topology"})
                st = routing_mod.analyze(topo)["statics"]      # with the domains: also 'overrides a protocol route'
                return self._send(200, routing_mod.path(topo, q.get("src", ""), q.get("dst", ""), q.get("vrf") or "default", st))
            if u.path == "/api/routing/trace":
                topo = store.topology()
                if topo is None:
                    return self._send(404, {"error": "No topology yet."})
                return self._send(200, routing_mod.trace(topo, q.get("q", ""), q.get("vrf") or "default"))
            if u.path == "/api/routing/table":
                topo = store.topology()
                n = next((x for x in (topo or {}).get("nodes", []) if x["id"] == q.get("node")), None)
                if n is None:
                    return self._send(404, {"error": "Unknown device."})
                return self._send(200, {"node": n["id"], "rib": n.get("rib"), "rib_info": n.get("rib_info"),
                                        "ip_protocols": n.get("ip_protocols")})
            if u.path.startswith("/api/config/"):
                q = parse_qs(u.query)
                cj = cfg_jobs.get((q.get("job") or [""])[0])
                if cj is None:
                    return self._send(404, {"error": "Unknown or expired job – read the configurations again."})
                if u.path == "/api/config/status":
                    return self._send(200, cfg_mod.Jobs.status(cj))
                if u.path == "/api/config/file":
                    name, text = cfg_mod.Jobs.file(cj, (q.get("id") or [""])[0])
                    if name is None:
                        return self._send(404, {"error": "Configuration not available"})
                    if (q.get("inline") or [""])[0]:
                        return self._send(200, {"name": name, "text": text, "mask": cj["mask"]})
                    return self._attach(name, text, "text/plain; charset=utf-8")
                if u.path == "/api/config/zip":
                    name, data = cfg_mod.Jobs.zip(cj)
                    return self._attach(name, data, "application/zip")
                return self._send(404, {"error": "not found"})
            if u.path == "/api/internet/status":
                ij = inet_jobs.get((parse_qs(u.query).get("job") or [""])[0])
                if ij is None:
                    return self._send(404, {"error": "Unknown or expired job."})
                return self._send(200, inet_mod.Jobs.status(ij))
            if u.path == "/api/archives":
                topo = None
                try:
                    topo = store.topology()
                except (OSError, ValueError):
                    pass
                return self._send(200, {"archives": store.archives(), "has_data": store.has_data(),
                                        "current": {"generated": (topo or {}).get("generated"),
                                                    "switches": sum(1 for n in (topo or {}).get("nodes") or []
                                                                    if n.get("managed"))}})
            if u.path == "/api/compare":
                # compare mode: the archived network map, shaped like /api/topology
                try:
                    full = store.archive_full(q.get("id"))
                except ValueError as e:
                    return self._send(404, {"error": str(e)})
                except Exception as e:      # analysis bug in an old map: say so instead of a broken page
                    log.exception("Compare: archive could not be analysed")
                    return self._send(500, {"error": f"Archive could not be analysed: {type(e).__name__}: {e}"})
                full["nodes"] = [routing_mod.strip_for_ui(n) for n in full["nodes"]]
                return self._send(200, full)
            if u.path == "/api/archive/export":
                import io
                from urllib.parse import quote
                buf = io.BytesIO()
                try:
                    name, _meta = store.export_archive(q.get("id"), buf)
                except ValueError as e:
                    return self._send(404, {"error": str(e)})
                ascii_name = name.encode("ascii", "replace").decode().replace("?", "_").replace('"', "_")
                return self._send(200, buf.getvalue(), "application/zip", {
                    "Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}"})
            if u.path == "/api/about":
                return self._send(200, _about(store, demo_dir))
            if u.path == "/api/update":          # notice only: what the check at start found (update.py)
                return self._send(200, update_mod.status())
            if u.path == "/api/logs":
                a = _about(store, demo_dir)
                txt = "".join(f"{k}: {v}\n" for k, v in a.items())
                return self._attach(_fname("yant-logs", "zip"), logs.zip_bytes(store.data_dir, txt), "application/zip")
            if u.path == "/api/settings":
                inv = store.inventory()
                cred = (inv.get("credentials") or [{}])[0]
                return self._send(200, {
                    "seeds": inv.get("seeds") or [], "scope": inv.get("scope") or [],
                    "scan_mode": inv.get("scan_mode") or "cdp", "targets": inv.get("targets") or [],
                    "target_neighbors": bool(inv.get("target_neighbors")),
                    "max_depth": inv.get("max_depth"), "read_routing": bool(inv.get("read_routing")),
                    "workers": _workers(inv.get("workers")) or WORKERS_DEFAULT,
                    "skip_hosts": _skip_hosts(inv.get("skip_hosts")),
                    "login_protection": _login_protection(inv),
                    "username": cred.get("username", ""), "jumphost": _jump_settings(inv),
                    "wlc": (inv.get("wlc") or {}).get("host", "") if isinstance(inv.get("wlc"), dict) else (inv.get("wlc") or ""),
                    "password_from_env": bool(os.environ.get(cred.get("password_env") or "")),
                    "profiles": prf_mod.listing(inv), "scan_profile": prf_mod.find(inv, inv.get("scan_profile")),
                    "inventory_exists": os.path.exists(store.inventory_path), "demo": bool(demo_dir)})
            if u.path == "/api/discover/status":
                return self._send(200, job.status())
            if u.path == "/api/export/html":          # the map as one HTML file for people without YANT (share.py)
                full = store.full()
                if full is None:
                    return self._send(404, {"error": "No topology yet"})
                body = share_mod.build(full, store.topology(), store.inventory(), store.data_dir)
                return self._attach(share_mod.filename(full), body, "text/html; charset=utf-8")
            if u.path == "/api/export/drawio":
                full = store.full()
                if full is None:
                    return self._send(404, {"error": "no topology"})
                xml = export_drawio.build(full, include_endpoints=q.get("endpoints") == "1", icons=q.get("icons") == "1",
                                          include_aps=q.get("aps", "1") == "1", include_inferred=q.get("inferred", "1") == "1",
                                          loops=q.get("loops", "1") == "1", loops_potential=q.get("loopspot", "1") == "1")
                return self._send(200, xml, "application/xml; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{_fname("topologie", "drawio")}"'})
            if u.path == "/api/export/cml":
                full = store.full()
                if full is None:
                    return self._send(404, {"error": "no topology"})
                opts = dict(store.inventory().get("cml") or {})
                if q.get("endpoints") == "1":
                    opts["include_endpoints"] = True
                if q.get("aps") == "1":
                    opts["include_aps"] = True
                if q.get("inferred") == "0":
                    opts["include_inferred"] = False
                y, _ = export_cml.build(full, opts)
                return self._send(200, y, "application/x-yaml; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{_fname("cml-lab", "yaml")}"'})
            return self._send(404, {"error": "not found"})

        def _import_archive(self):
            """Upload of a .yant file (raw body): streamed into a temporary file, then checked and unpacked as a new
            archive. The current network map is not touched."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if n <= 0:
                return self._send(400, {"error": "The file is empty."})
            if n > IMPORT_UPLOAD_MAX:
                return self._send(413, {"error": "The file is too large (more than 2 GB)."})
            if not job.hold("Importing an archive"):
                return self._send(409, {"error": job.busy_text()})
            os.makedirs(store.archive_dir, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".upload-", suffix=".yant", dir=store.archive_dir)
            try:
                with os.fdopen(fd, "wb") as f:
                    left = n
                    while left > 0:
                        chunk = self.rfile.read(min(left, 1 << 20))
                        if not chunk:
                            break
                        f.write(chunk)
                        left -= len(chunk)
                if left:
                    return self._send(400, {"error": "The upload was interrupted."})
                meta = store.import_archive(tmp)
                log.info("Archive imported: %s (%s)", meta.get("name"), meta.get("id"))
                return self._send(200, {"imported": meta})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except OSError as e:
                log.exception("Archive import failed")
                return self._send(500, {"error": f"Could not save the archive: {e}"})
            finally:
                job.release()
                try:
                    os.remove(tmp)
                except OSError:
                    pass

        def _post(self):
            u = urlparse(self.path)
            if self._foreign():       # every POST changes something or uses the credentials in memory
                return self._send(403, {"error": "Request from another page refused"})
            if u.path == "/api/archive/import":
                return self._import_archive()
            if u.path in ("/api/discover/cancel", "/api/discover/skip", "/api/archive", "/api/archive/restore",
                          "/api/archive/delete", "/api/data/discard", "/api/data/wipe"):
                body = self._json()
                if u.path == "/api/discover/cancel":
                    return self._send(200 if job.cancel() else 409, {"ok": True} if job.running else
                                      {"error": "No scan is running."})
                if u.path == "/api/discover/skip":
                    if not job.running:
                        return self._send(409, {"error": "No scan is running."})
                    return self._send(200, {"ok": job.skip(str(body.get("ip") or ""))})
                if not job.hold("Archiving / restoring / deleting"):
                    return self._send(409, {"error": job.busy_text()})
                try:
                    if u.path == "/api/archive":
                        return self._send(200, store.archive(body.get("name")))
                    if u.path == "/api/archive/delete":
                        return self._send(200, store.delete_archive(body.get("id")))
                    if u.path == "/api/data/discard":
                        if body.get("confirm") is not True:      # never by accident: the UI asks first
                            return self._send(400, {"error": "Not confirmed."})
                        return self._send(200, store.discard_data())
                    if u.path == "/api/data/wipe":
                        if body.get("confirm") != "DELETE":      # typed by the user in the dialog
                            return self._send(400, {"error": "Not confirmed."})
                        res = store.wipe(archives=bool(body.get("archives")), host_keys=bool(body.get("host_keys")),
                                         settings=bool(body.get("settings")))
                        log.info("All scan data deleted (%d entries%s)", len(res["deleted"]),
                                 ", network settings reset" if res["settings"] else "")
                        return self._send(200, res)
                    return self._send(200, store.restore(body.get("id")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                except OSError as e:
                    log.exception("Archive / restore / delete failed")
                    return self._send(500, {"error": f"Could not move the files: {e}. Close programs that use the "
                                                     "data folder (e.g. a sync client) and try again."})
                finally:
                    job.release()
            if u.path == "/api/layout":
                body = self._json()
                with WRITE_LOCK:       # read, change, write as one step (a scan may save the layout at the same time)
                    lay = store.layout()
                    lay["positions"] = body.get("positions", {})
                    lay["new"] = [] if body.get("ack_new") else lay.get("new", [])
                    store.save_layout(lay)
                return self._send(200, {"ok": True})
            if u.path == "/api/layout/routing":
                # positions of the domains / border routers in the routing view (moved by hand); {} = automatic
                body = self._json()
                try:
                    rpos = {str(k): {"x": float(v["x"]), "y": float(v["y"])}
                            for k, v in (body.get("positions") or {}).items() if isinstance(v, dict)}
                except (KeyError, TypeError, ValueError, AttributeError):
                    raise BadRequest("Invalid positions.") from None
                with WRITE_LOCK:
                    lay = store.layout()
                    lay["routing_pos"] = rpos
                    store.save_layout(lay)
                return self._send(200, {"ok": True})
            if u.path == "/api/layout/alt":
                # what was moved by hand in the displays "Blocks" and "Tree" of the topology; {} = automatic
                body = self._json()
                try:
                    alt = alt_layout(body.get("alt"))
                except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                    raise BadRequest("Invalid arrangement.") from None
                with WRITE_LOCK:
                    lay = store.layout()
                    lay["alt"] = alt
                    store.save_layout(lay)
                return self._send(200, {"ok": True})
            if u.path == "/api/override":
                body = self._json()
                if not body.get("id"):
                    return self._send(400, {"error": "id missing"})
                store.set_override(body["id"], body.get("kind"))
                return self._send(200, {"ok": True})
            if u.path == "/api/loop-ack":
                body = self._json()
                if not body.get("key"):
                    return self._send(400, {"error": "key missing"})
                store.set_loop_ack(body["key"], body.get("events") or [])
                return self._send(200, {"ok": True})
            if u.path == "/api/layout/auto":
                topo = store.topology()
                if topo is None:
                    return self._send(404, {"error": "no topology"})
                # with the inferred devices (hubs, unmanaged switches, APs) – store.full() adds them and lays
                # out every device without a position
                with WRITE_LOCK:
                    keep = {k: v for k, v in store.layout().items() if k not in ("positions", "new")}
                    store.save_layout(dict(keep, positions={}, new=[]))
                    pos = store.full()["positions"]
                    store.save_layout(dict(keep, positions=pos, new=[]))
                return self._send(200, {"positions": pos})
            if u.path == "/api/discover":
                body = self._json()
                extra = body.get("extra")
                if extra and not body.get("password") and (session_creds.get("pw") or demo_dir):
                    # retry with additional credentials: remaining credentials from the last scan
                    if session_creds.get("inv"):
                        inv, pw = json.loads(json.dumps(session_creds["inv"])), dict(session_creds["pw"])
                    else:
                        inv, pw = _scan_params(store, {}, demo_dir)
                else:
                    if extra and not body.get("password"):
                        return self._send(400, {"error": "Please run a normal scan with password first "
                                                         "(the password is not stored).", "need_scan": True})
                    try:
                        inv, pw = _scan_params(store, body, demo_dir)
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    if body.get("save"):
                        _save_settings(store, inv)
                if extra:
                    ip = (extra.get("ip") or "").strip()
                    if not ip or not extra.get("username") or not extra.get("password"):
                        return self._send(400, {"error": "Enter IP, username and password."})
                    session_extra[ip] = {"username": extra["username"].strip(), "password": extra["password"],
                                         "enable": extra.get("enable") or ""}
                # prepend device-specific credentials (in memory only)
                creds = [c for c in inv.get("credentials") or [] if not str(c.get("name", "")).startswith("device-")]
                for ip, c in session_extra.items():
                    name = f"device-{ip}"
                    creds.insert(0, {"name": name, "username": c["username"], "subnets": [f"{ip}/32"]})
                    pw[name] = c["password"]
                    if c.get("enable"):
                        pw[name + ":enable"] = c["enable"]
                inv["credentials"] = creds
                session_creds.update(inv=inv, pw=pw)
                # quick scan: known switches from the last scan, reuse static data
                prev = store.topology() if body.get("mode") == "quick" else None
                if job.running:
                    return self._send(409, {"started": False, "error": job.busy_text()})
                bad = _check_jumphost(inv, pw, demo_dir, store.data_dir)
                if bad:      # unknown host key, wrong jumphost login …: ask in the dialog instead of a failed scan
                    return self._send(400, dict(bad, started=False))
                arc = " ".join(str(body.get("archive") or "").split())[:80] or None
                ok = job.start(store, inv, pw, demo_dir, raw_dir, previous=prev, archive=arc)
                if ok and "profile" in body and body.get("save"):
                    _profile_used(store, body.get("profile"))
                return self._send(200 if ok else 409, {"started": ok, "error": None if ok else job.busy_text()})
            if u.path == "/api/poe/refresh":
                body = self._json()
                if body.get("password") or demo_dir:
                    try:
                        inv, pw = _scan_params(store, body, demo_dir)
                    except ValueError as e:
                        return self._send(400, {"error": str(e)})
                    session_creds.update(inv=inv, pw=pw)
                elif session_creds:
                    inv, pw = session_creds["inv"], session_creds["pw"]
                else:
                    try:
                        inv, pw = _scan_params(store, {}, demo_dir)   # password possibly from environment variable
                    except ValueError:
                        return self._send(401, {"need_password": True})
                # reserved like a scan: a scan finishing meanwhile must not be overwritten with the older topology
                if not job.hold("A PoE refresh"):
                    return self._send(409, {"error": job.busy_text()})
                try:
                    return self._send(200, refresh_poe(store, inv, pw, demo_dir))
                finally:
                    job.release()
            if u.path == "/api/rescan":
                body = self._json()
                try:
                    cr = self._creds(body)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                if cr is None:
                    return self._send(401, {"need_password": True})
                if store.topology() is None:
                    return self._send(400, {"error": "No topology yet – run a scan first."})
                ids = [str(x) for x in body.get("ids") or [] if x]
                if not ids:
                    return self._send(400, {"error": "No device selected."})
                ok = job.start_rescan(store, cr[0], cr[1], demo_dir, ids, bool(body.get("neighbors")))
                return self._send(200 if ok else 409, {"started": ok, "error": None if ok else job.busy_text()})
            if u.path == "/api/internet/find":
                body = self._json()
                try:
                    target = inet_mod.check_target(body.get("target"))
                    cr = self._creds(body)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                if cr is None:
                    return self._send(401, {"need_password": True})
                if not job.hold("A traceroute"):         # no scan, archive or restore while it runs
                    return self._send(409, {"error": job.busy_text()})
                try:
                    full = store.full()
                    node = next((n for n in (full or {}).get("nodes") or [] if n["id"] == body.get("from")
                                 and n.get("managed") and n.get("ip")), None)
                    if node is None:
                        raise ValueError("Select a polled device to start on.")

                    def save(tr):
                        with WRITE_LOCK:
                            store.save_internet(inet_mod.with_trace(store.internet(), tr, full))
                    ij = inet_jobs.start(Discovery(cr[0], cr[1], demo_dir=demo_dir, data_dir=store.data_dir),
                                         node, target, full, save, job.release, body.get("vrf"))
                except ValueError as e:
                    job.release()
                    return self._send(400, {"error": str(e)})
                except BaseException:
                    job.release()
                    raise
                return self._send(200, inet_mod.Jobs.status(ij))
            if u.path == "/api/internet/stop":
                ij = inet_jobs.get(self._json().get("job"))
                if ij is not None:
                    ij["stop"].set()
                return self._send(200, {"ok": True})
            if u.path == "/api/internet":
                body = self._json()
                full = store.full()
                if full is None:
                    return self._send(400, {"error": "No topology yet – run a scan first."})
                ids = {n["id"] for n in full["nodes"]}
                node, to = body.get("node"), body.get("to")
                if (body.get("action") != "auto" and node not in ids) or (to is not None and to not in ids):
                    return self._send(400, {"error": "Unknown device."})
                try:
                    with WRITE_LOCK:
                        st = inet_mod.change(store.internet(), body.get("action"), node, to, body.get("pos"))
                        store.save_internet(st)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"internet": inet_mod.build(full, st)})
            if u.path == "/api/config/fetch":
                body = self._json()
                try:
                    cr = self._creds(body)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                if cr is None:
                    return self._send(401, {"need_password": True})
                if job.running:
                    return self._send(409, {"error": "A scan is currently running – try again afterwards."})
                topo = store.topology()
                if topo is None:
                    return self._send(400, {"error": "No topology yet – run a scan first."})
                want = set(body.get("ids") or [])
                nodes = [n for n in topo["nodes"] if n.get("managed") and n.get("ip") and (not want or n["id"] in want)]
                if not nodes:
                    return self._send(400, {"error": "No polled device selected."})
                d = Discovery(cr[0], cr[1], demo_dir=demo_dir, data_dir=store.data_dir)   # no raw_dir: never on disk
                jid = cfg_jobs.start(d, nodes, body.get("mask", True))
                return self._send(200, cfg_mod.Jobs.status(cfg_jobs.get(jid)))
            if u.path == "/api/device-ip":
                body = self._json()
                try:
                    return self._send(200, _set_device_ip(store, body.get("hostname"), body.get("ip")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if u.path == "/api/scan-profile":
                body = self._json()
                try:
                    return self._send(200, _change_profile(store, body))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if u.path == "/api/device-note":
                body = self._json()
                try:
                    return self._send(200, _set_device_note(store, body.get("hostname"), body.get("note")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if u.path == "/api/device-tier":
                body = self._json()
                try:
                    return self._send(200, _set_device_tier(store, body.get("hostname"), body.get("tier")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if u.path == "/api/device-ip/test":
                body = self._json()
                if session_creds:
                    inv, pw = session_creds["inv"], session_creds["pw"]
                else:
                    try:
                        inv, pw = _scan_params(store, {}, demo_dir)
                    except ValueError:
                        return self._send(400, {"ok": False, "error": "Please run a scan first – the password is "
                                                                     "only kept in memory."})
                return self._send(200, _test_device_ip(inv, pw, demo_dir, store.data_dir, body.get("hostname"),
                                                       body.get("ip")))
            if u.path == "/api/test-login":
                body = self._json()
                try:
                    inv, pw = _scan_params(store, body, demo_dir)
                except ValueError as e:
                    return self._send(400, {"ok": False, "error": str(e)})
                return self._send(200, _test_login(inv, pw, demo_dir, store.data_dir))
            return self._send(404, {"error": "not found"})

        def _file(self, rel):
            p = os.path.normpath(os.path.join(WEB, rel))
            if os.path.commonpath([p, os.path.normpath(WEB)]) != os.path.normpath(WEB) or not os.path.isfile(p):
                return self._send(404, {"error": "not found"})
            with open(p, "rb") as f:
                self._send(200, f.read(), TYPES.get(os.path.splitext(p)[1], "application/octet-stream"))

    return H


_KIND = {"sw": "Switch (L2)", "l3": "L3 switch", "router": "Router", "fw": "Firewall / gateway", "ap": "Access point",
         "phone": "IP phone", "unm": "Unmanaged switch", "hub": "Hub", "other": "Device"}


def _inventory_table(full, ids=None):
    """Header + rows of the inventory list (all polled devices or the filtered ids, in that order)."""
    rows = (full.get("analysis") or {}).get("inventory", {}).get("rows") or []
    if ids:
        by = {r["id"]: r for r in rows}
        rows = [by[i] for i in ids if i in by]
    header = ["Hostname", "Type", "IP address", "Model", "Members", "Serial numbers", "Software", "Uptime",
              "Last reload reason", "System restarted at", "Mode", "Ports used", "Ports total", "Port utilization %", "Note"]
    notes = full.get("notes") or {}
    out = []
    for r in rows:
        pct = round(100 * r["ports_used"] / r["ports_total"]) if r.get("ports_total") else None
        out.append([r["host"], _KIND.get(r.get("kind"), r.get("kind")), r.get("ip"), r.get("model"), r.get("members") or 1,
                    ", ".join(r.get("serials") or []), r.get("version"), r.get("uptime"), r.get("reload_reason"),
                    r.get("restarted_at"), r.get("sw_mode") or "", r.get("ports_used"), r.get("ports_total"), pct,
                    (notes.get(str(r["host"]).lower()) or notes.get(str(r["id"]).lower()) or {}).get("text") or ""])
    return header, out


def _jump_settings(inv):
    j = inv.get("jumphost") or {}
    if isinstance(j, str):
        j = {"host": j}
    host = str(j.get("host") or "")
    if host and j.get("port") and int(j["port"]) != 22:
        host = f"{host}:{j['port']}"
    return {"host": host, "username": j.get("username") or "", "key_file": j.get("key_file") or "",
            "password_from_env": bool(os.environ.get(j.get("password_env") or ""))}


def _split(v):
    if isinstance(v, list):
        items = v
    else:
        items = str(v or "").replace(";", ",").replace("\n", ",").split(",")
    return [x.strip() for x in items if x and x.strip()]


def _about(store, demo_dir):
    """Version and environment for "About YANT" (header) – what a bug report needs."""
    import platform
    from . import RELEASED, __version__
    try:
        from importlib.metadata import version as _pkg_version
        netmiko = _pkg_version("netmiko")
    except Exception:          # not installed (demo) or no metadata
        netmiko = None
    osname = f"{platform.system()} {platform.release()}"
    try:                       # Python reports Windows 11 as release "10": the build number tells them apart
        if platform.system() == "Windows" and int(platform.version().split(".")[-1]) >= 22000:
            osname = "Windows 11"
    except ValueError:
        pass
    from .collector import paramiko_version, paramiko_too_new
    pmk = paramiko_version()
    return {"name": "YANT", "version": __version__, "released": RELEASED, "python": platform.python_version(),
            "netmiko": netmiko, "paramiko": pmk, "paramiko_too_new": paramiko_too_new(pmk), "os": osname,
            "data_dir": os.path.relpath(store.data_dir) if not os.path.isabs(store.data_dir) else store.data_dir,
            "demo": bool(demo_dir)}


IMPORT_UPLOAD_MAX = 2 << 30   # archive upload (.yant) at most 2 GB
WORKERS_DEFAULT = 8
WORKERS_MAX = 32      # GUI limit; a higher value only via inventory.yaml (AAA load, lockout risk, IPS alarms)


LOGIN_PROTECTION = ("strict", "normal", "off")


def _login_protection(inv):
    """Level for the scan dialog: the saved choice, otherwise derived from the numbers in inventory.yaml."""
    lp = str(inv.get("login_protection") or "").lower()
    if lp in LOGIN_PROTECTION:
        return lp
    from .discovery import AUTH_FAIL_LIMIT, AUTH_FAIL_LIMIT_KNOWN

    def num(k, d):
        v = inv.get(k, d)
        return int(v) if str(v).strip().isdigit() else d
    lim, known = num("auth_fail_limit", AUTH_FAIL_LIMIT), num("auth_fail_limit_known", AUTH_FAIL_LIMIT_KNOWN)
    if not lim and not known:
        return "off"
    return "strict" if lim and known and known <= lim else "normal"


def _skip_hosts(v):
    from .discovery import skip_patterns
    return skip_patterns(v)


def _workers(v):
    """Positive int from the setting, else None."""
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def _scan_params(store, body, demo_dir):
    """Build the inventory from the saved settings + the input in the dialog."""
    inv = dict(store.inventory())
    mode = body.get("scan_mode") or inv.get("scan_mode") or "cdp"
    if mode not in ("cdp", "ips"):
        raise ValueError("Unknown scan mode")
    inv["scan_mode"] = mode
    if mode == "ips":
        raw = body.get("targets") if "targets" in body else (inv.get("targets") or [])
        try:
            targets = scope_mod.validate(scope_mod.split(raw))
        except ValueError as e:
            raise ValueError(str(e).replace("in scope", "in the IP list")) from None
        if not [t for t in targets if not t.startswith("!")]:
            raise ValueError("Please enter at least one network, range or IP address.")
        try:
            n = len(scope_mod.expand(targets))
        except ValueError as e:
            raise ValueError(f"IP list: {e}") from None
        if not n:
            raise ValueError("The IP list contains no address (everything excluded?).")
        inv["targets"] = targets
        if "target_neighbors" in body:
            inv["target_neighbors"] = bool(body.get("target_neighbors"))
    seeds = _split(body.get("seeds")) if "seeds" in body else (inv.get("seeds") or [])
    if not seeds and mode == "cdp":
        raise ValueError("Please enter at least one switch (hostname or IP).")
    scope = scope_mod.validate(scope_mod.split(body.get("scope") if "scope" in body else (inv.get("scope") or [])))
    inv["seeds"], inv["scope"] = seeds, scope
    if body.get("login_protection") not in (None, ""):
        lp = str(body["login_protection"]).lower()
        if lp not in LOGIN_PROTECTION:
            raise ValueError(f"Login protection: strict, normal or off (not '{body['login_protection']}').")
        inv["login_protection"] = lp
    if "skip_hosts" in body:
        sk = _skip_hosts(body.get("skip_hosts"))
        bad = [p for p in sk if not re.fullmatch(r"[a-z0-9_.*?\-\[\]!]+", p)]
        if bad:
            raise ValueError(f"Do not log in to: '{bad[0]}' is not a host name pattern (letters, digits, - _ . and * ?).")
        inv["skip_hosts"] = sk
    if "max_hops" in body:
        h = str(body.get("max_hops") if body.get("max_hops") is not None else "").strip()
        if h and not (h.isdigit() and int(h) <= 99):
            raise ValueError(f"Max. hops: a number from 0 to 99, empty = no limit (not '{h}').")
        inv["max_depth"] = int(h) if h else None
    if "read_routing" in body:
        inv["read_routing"] = bool(body.get("read_routing")) and str(body.get("read_routing")).lower() not in ("false", "0")
    if body.get("workers") not in (None, ""):
        n = _workers(body.get("workers"))
        if n is None or (n > WORKERS_MAX and n != _workers(inv.get("workers"))):
            raise ValueError(f"Parallel SSH sessions: a number from 1 to {WORKERS_MAX} (not '{body.get('workers')}').")
        inv["workers"] = n
    inv.pop("device_type", None)     # the driver is chosen per device (CDP/LLDP platform)
    if "jump_host" in body:
        jh = (body.get("jump_host") or "").strip()
        if jh:
            port = 22
            if jh.count(":") == 1:
                jh, p = jh.split(":")
                if not p.isdigit():
                    raise ValueError("Jumphost: invalid port")
                port = int(p)
            j = {"host": jh, "username": (body.get("jump_user") or "").strip()}
            if port != 22:
                j["port"] = port
            old = inv.get("jumphost") if isinstance(inv.get("jumphost"), dict) else {}
            if (body.get("jump_key") or "").strip():
                j["key_file"] = body["jump_key"].strip()
            elif "jump_key" not in body and old.get("key_file"):
                j["key_file"] = old["key_file"]      # no field in the dialog any more: keep a key file from inventory.yaml
            if old.get("password_env"):
                j["password_env"] = old["password_env"]
            if not j["username"]:
                raise ValueError("Jumphost: please enter a username.")
            inv["jumphost"] = j
        else:
            inv.pop("jumphost", None)
    if "wlc" in body:
        w = (body.get("wlc") or "").strip()
        if w:
            inv["wlc"] = {"host": w}
        else:
            inv.pop("wlc", None)
    pw = {}
    creds = inv.get("credentials") or []
    user = (body.get("username") or "").strip()
    if user:
        # input in the dialog applies to all switches; additional profiles with a subnet are kept
        others = [c for c in creds if c.get("subnets")]
        base = next((c for c in creds if not c.get("subnets")), {})
        inv["credentials"] = others + [dict(base, name="default", username=user)]
    elif not creds and not demo_dir:
        raise ValueError("Please enter a username.")
    inv.setdefault("credentials", [{"name": "default", "username": user}])
    for c in inv["credentials"]:
        name = c.get("name", "default")
        p = os.environ.get(c.get("password_env") or "", "") or c.get("password", "")
        if name == "default" and body.get("password"):
            p = body["password"]
        pw[name] = p
        en = body.get("enable") if name == "default" else None
        en = en or os.environ.get(c.get("enable_env") or "", "")
        if en:
            pw[name + ":enable"] = en
    if not demo_dir and not pw.get("default") and not any(pw.values()):
        raise ValueError("Please enter a password.")
    if body.get("jump_password"):
        pw["jumphost"] = body["jump_password"]
    if body.get("jump_trust"):
        pw["jumphost:trust"] = body["jump_trust"]
    return inv, pw


def _locked(fn):
    """Read, change and write inventory.yaml as one step (two requests at once must not lose a change)."""
    def wrap(*a, **kw):
        with WRITE_LOCK:
            return fn(*a, **kw)
    wrap.__name__, wrap.__doc__ = fn.__name__, fn.__doc__
    return wrap


@_locked
def _save_settings(store, inv):
    """Write seeds, scope, jumphost and username to inventory.yaml – never a password."""
    cur = dict(store.inventory())
    cur["seeds"], cur["scope"] = inv["seeds"], inv["scope"]
    cur["scan_mode"] = inv.get("scan_mode") or "cdp"
    if inv.get("targets"):
        cur["targets"] = inv["targets"]
    if inv.get("target_neighbors"):
        cur["target_neighbors"] = True
    else:
        cur.pop("target_neighbors", None)
    if inv.get("max_depth") is not None:
        cur["max_depth"] = inv["max_depth"]
    else:
        cur.pop("max_depth", None)
    cur.pop("device_type", None)
    if _workers(inv.get("workers")):
        cur["workers"] = _workers(inv["workers"])
    if inv.get("login_protection") in LOGIN_PROTECTION:
        cur["login_protection"] = inv["login_protection"]
    if inv.get("skip_hosts"):
        cur["skip_hosts"] = list(inv["skip_hosts"])
    else:
        cur.pop("skip_hosts", None)
    if inv.get("read_routing"):
        cur["read_routing"] = True
    else:
        cur.pop("read_routing", None)
    if inv.get("jumphost"):
        cur["jumphost"] = inv["jumphost"]
    else:
        cur.pop("jumphost", None)
    if inv.get("wlc"):
        cur["wlc"] = inv["wlc"]
    else:
        cur.pop("wlc", None)
    creds = []
    for c in inv.get("credentials") or []:
        c = {k: v for k, v in c.items() if k != "password"}
        creds.append(c)
    cur["credentials"] = creds
    update_inventory(store.inventory_path, cur)       # only the changed keys – comments stay


def _fixed_ips(inv):
    """{hostname (lower case): IP} from 'devices' in inventory.yaml (fixed login IPs)."""
    return {str(e.get("hostname") or e.get("name")).lower(): e["ip"] for e in inv.get("devices") or []
            if e.get("ip") and (e.get("hostname") or e.get("name"))}


@_locked
def _set_device_ip(store, hostname, ip):
    """Set (or remove with ip='') the fixed login IP of a device in inventory.yaml."""
    import ipaddress
    hostname = str(hostname or "").strip()
    ip = str(ip or "").strip()
    if not hostname:
        raise ValueError("hostname missing")
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError(f"Invalid IP address: {ip}") from None
    cur = dict(store.inventory())
    devs = [dict(e) for e in cur.get("devices") or []]
    hit = next((e for e in devs if str(e.get("hostname") or e.get("name") or "").lower() == hostname.lower()), None)
    if ip:
        if hit is None:
            devs.append({"hostname": hostname, "ip": ip})
        else:
            hit["ip"] = ip
    elif hit is not None:
        hit.pop("ip", None)
        if set(hit) <= {"hostname", "name"}:       # nothing else left in the entry
            devs.remove(hit)
    if devs:
        cur["devices"] = devs
    else:
        cur.pop("devices", None)
    update_inventory(store.inventory_path, cur)       # only the changed keys – comments stay
    return {"ok": True, "fixed_ips": _fixed_ips(cur)}


@_locked
def _change_profile(store, body):
    inv = prf_mod.change(store.inventory(), body.get("action"), body.get("name"), body.get("settings"), body.get("new_name"))
    update_inventory(store.inventory_path, inv)
    return {"ok": True, "profiles": prf_mod.listing(inv), "scan_profile": inv.get("scan_profile")}


@_locked
def _profile_used(store, name):
    cur = store.inventory()
    new = prf_mod.used(cur, name)
    if new != cur:
        update_inventory(store.inventory_path, new)


@_locked
def _set_device_note(store, hostname, note):
    """Set (or remove with an empty text) the note of a device: 'notes:' in inventory.yaml, key = hostname."""
    import datetime
    from .store import NOTE_MAX
    hostname = str(hostname or "").strip()
    if not hostname:
        raise ValueError("hostname missing")
    text = str(note or "").replace("\r\n", "\n").strip()
    if len(text) > NOTE_MAX:
        raise ValueError(f"The note is too long (at most {NOTE_MAX} characters).")
    cur = dict(store.inventory())
    notes = dict(cur.get("notes") or {}) if isinstance(cur.get("notes"), dict) else {}
    key = next((k for k in notes if str(k).lower() == hostname.lower()), hostname)
    if text:
        at = datetime.datetime.now().isoformat(timespec="minutes")
        notes[key] = {"text": text, "at": at}
    else:
        notes.pop(key, None)
    if notes:
        cur["notes"] = notes
    else:
        cur.pop("notes", None)
    update_inventory(store.inventory_path, cur)       # only the changed keys – comments stay
    return {"ok": True, "note": {"text": text, "at": at} if text else None}


@_locked
def _set_device_tier(store, hostname, tier):
    """Set (or remove with tier='') the tier of a device in inventory.yaml: core, distribution or access."""
    hostname = str(hostname or "").strip()
    tier = str(tier or "").strip().lower()
    if not hostname:
        raise ValueError("hostname missing")
    if tier and tier not in ("core", "datacenter", "datacenter_access", "distribution", "access"):
        raise ValueError(f"Unknown tier: {tier}")
    cur = dict(store.inventory())
    devs = [dict(e) for e in cur.get("devices") or []]
    hit = next((e for e in devs if str(e.get("hostname") or e.get("name") or "").lower() == hostname.lower()), None)
    if tier:
        if hit is None:
            devs.append({"hostname": hostname, "tier": tier})
        else:
            hit["tier"] = tier
    elif hit is not None:
        hit.pop("tier", None)
        if set(hit) <= {"hostname", "name"}:
            devs.remove(hit)
    if devs:
        cur["devices"] = devs
    else:
        cur.pop("devices", None)
    update_inventory(store.inventory_path, cur)       # only the changed keys – comments stay
    return {"ok": True}


def _test_device_ip(inv, pw, demo_dir, data_dir, hostname, ip):
    """Log in via the chosen IP and compare the hostname."""
    from . import parsers as P
    from .collector import SessionError
    ip = str(ip or "").strip()
    if not ip:
        return {"ok": False, "error": "IP missing"}
    d = Discovery(inv, pw, demo_dir=demo_dir, data_dir=data_dir)
    try:
        with d.session(ip, hostname) as s:
            v = P.parse_show_version(s.run("show version"))
            name = v.get("hostname") or s.prompt_hostname() or ip
    except SessionError as e:
        return {"ok": False, "error": str(e), "reason": e.reason}
    except Exception as e:
        return {"ok": False, "error": f"{e.__class__.__name__}: {e}"}
    finally:
        d.close()
    match = P.strip_domain(name).lower() == P.strip_domain(str(hostname or "")).lower()
    return {"ok": True, "hostname": name, "match": match}


def _test_login(inv, pw, demo_dir, data_dir=None):
    """Log in to the first seed (via the jumphost, if configured) and read show version."""
    import socket
    from . import parsers as P
    from .collector import SessionError
    d = Discovery(inv, pw, demo_dir=demo_dir, data_dir=data_dir)
    if inv.get("scan_mode") == "ips":
        # first address of the list that answers on port 22 (at most the first 256 addresses are checked)
        from .collector import probe_ssh
        cand = scope_mod.expand(inv.get("targets") or [])[:256]
        if demo_dir:
            dd = os.path.join(demo_dir, "devices")
            have = set(os.listdir(dd)) if os.path.isdir(dd) else set()
            hit = next((ip for ip in cand if ip in have), None)
        elif d.jump is not None:
            hit = cand[0] if cand else None
        else:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=64) as ex:
                res = list(ex.map(lambda ip: probe_ssh(ip, timeout=1.0), cand))
            hit = next((ip for ip, r in zip(cand, res) if r is None), None)
        if hit is None:
            return {"ok": False, "error": f"None of the first {len(cand)} addresses of the IP list answers on port 22"}
        inv = dict(inv, seeds=[hit])
    host = inv["seeds"][0]
    ip = host
    if d.jump is None and not demo_dir:
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            return {"ok": False, "error": f"{host}: name cannot be resolved"}
    via = {"jumphost": d.jump.label()} if d.jump is not None else {}
    try:
        if d.jump is not None:
            d.jump.connect()
        with d.session(ip) as s:
            v = P.parse_show_version(s.run("show version"))
            name = v.get("hostname") or s.prompt_hostname() or ip
            cdp = P.parse_cdp_neighbors_detail(s.run("show cdp neighbors detail"))
    except SessionError as e:
        out = dict(via, ok=False, error=str(e), reason=e.reason)
        if e.reason == "hostkey" and d.jump is not None and d.jump.fingerprint:
            out["hostkey"] = {"host": d.jump.label(), "fingerprint": d.jump.fingerprint,
                              "changed": "CHANGED" in str(e)}
        return out
    except Exception as e:
        return dict(via, ok=False, error=f"{e.__class__.__name__}: {e}")
    finally:
        d.close()
    return dict(via, ok=True, hostname=name, ip=ip, model=v.get("model"), version=v.get("version"),
                os="NX-OS" if v.get("os") == "nxos" else "IOS/IOS-XE", cdp_neighbors=len(cdp))


def _check_jumphost(inv, pw, demo_dir, data_dir):
    """Before a scan: connect to the jumphost once (host key, login). None if fine or no jumphost; otherwise the
    error for the dialog – with 'hostkey', so that the dialog shows 'Trust this host key' as for Test connection."""
    if demo_dir or not inv.get("jumphost"):
        return None
    from .collector import Jumphost, SessionError
    j = Jumphost.from_inventory(inv, pw, data_dir)
    if j is None:
        return None
    try:
        j.connect()
    except SessionError as e:
        out = {"error": str(e), "reason": e.reason, "jumphost": j.label()}
        if e.reason == "hostkey" and j.fingerprint:
            out["hostkey"] = {"host": j.label(), "fingerprint": j.fingerprint, "changed": "CHANGED" in str(e)}
        return out
    finally:
        j.close()
    return None


def _fname(base, ext):
    return f"{base}-{datetime.datetime.now():%Y%m%d-%H%M}.{ext}"


class _Server(ThreadingHTTPServer):
    """On Windows SO_REUSEADDR (HTTPServer's default) lets a second YANT bind a port that is already in use – the
    browser then talks to the old instance (e.g. the demo showed the last real scan). Claim the port exclusively."""
    if os.name == "nt":
        allow_reuse_address = False

        def server_bind(self):
            import socket
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            super().server_bind()


FALLBACK_PORTS = [8765, 8766, 8767, 18080, 18765, 28080, 38080, 48080]


def _bind(host, port, handler):
    """Try the requested port; if it is in use or blocked by Windows
    (Hyper-V/WSL/Docker reserve port ranges -> WinError 10013), use another one."""
    tried = []
    for p in [port] + [x for x in FALLBACK_PORTS if x != port] + [0]:
        try:
            return _Server((host, p), handler), tried
        except OSError as e:
            tried.append((p, e))
    raise tried[-1][1]


def serve(store, host="127.0.0.1", port=8080, demo_dir=None, raw_dir=None, open_browser=True):
    httpd, tried = _bind(host, port, make_handler(store, demo_dir, raw_dir))
    for p, e in tried:
        print(f"Port {p} not available ({e.__class__.__name__}: {getattr(e, 'strerror', e) or e}) – trying another port …")
    port = httpd.server_address[1]
    url = f"http://{host}:{port}/"
    from . import __version__
    print(f"YANT v{__version__} is running on {url}  (press Ctrl+C to stop)")
    from .collector import PARAMIKO_HINT, paramiko_version, paramiko_too_new
    pmk = paramiko_version()
    if not demo_dir and paramiko_too_new(pmk):
        import textwrap
        hint = PARAMIKO_HINT.format(v=pmk)
        log.warning(hint)
        print("\n" + textwrap.fill(hint, 100, initial_indent="WARNING: ", subsequent_indent="         ",
                                   break_on_hyphens=False) + "\n")
    # update notice (only a notice, nothing is downloaded): once at start, in the background
    try:
        upd_on = store.inventory().get("update_check", True) is not False
    except Exception:
        upd_on = True

    def _upd_done(st):
        if st.get("newer"):
            print(f"\nUpdate available: YANT {st['latest']} (installed {st['current']}) – {st['url']}\n")
    update_mod.check_async(upd_on, _upd_done)
    if open_browser:
        try:
            import webbrowser
            threading.Timer(0.8, lambda: webbrowser.open(url)).start()
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
