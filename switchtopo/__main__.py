"""Command line:

  python -m switchtopo demo                       load the demo network and start the web UI
  python -m switchtopo discover                   scan the real network (inventory.yaml)
  python -m switchtopo serve                      start the web UI (http://127.0.0.1:8080)
  python -m switchtopo export drawio -o plan.drawio
  python -m switchtopo export cml -o lab.yaml
"""
import argparse
import getpass
import logging
import os
import sys

import yaml

from .store import Store, atomic_write, update_inventory

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO_DIR = os.path.join(ROOT, "demo")
log = logging.getLogger("switchtopo")


def demo_inventory(demo_dir=DEMO_DIR):
    """Path of the demo settings. demo/inventory.yaml is not part of the repository (no inventory.yaml ever is): it is
    created from the template inventory.demo.yaml. Without a seed (settings wiped in the UI) the missing keys are
    filled in again, so that the demo always starts."""
    path = os.path.join(demo_dir, "inventory.yaml")
    with open(os.path.join(demo_dir, "inventory.demo.yaml"), encoding="utf-8") as f:
        text = f.read()
    if not os.path.exists(path):
        atomic_write(path, text)
        return path
    inv = Store(demo_dir, path).inventory()
    if not inv.get("seeds"):
        update_inventory(path, {**yaml.safe_load(text), **{k: v for k, v in inv.items() if v not in (None, [], {}, "")}})
    return path


def _passwords(inv, ask=True):
    pw = {}
    for c in inv.get("credentials") or []:
        name = c.get("name", "default")
        p = c.get("password") or os.environ.get(c.get("password_env") or "", "")
        if not p and ask:
            p = getpass.getpass(f"Password for {c.get('username')} ({name}): ")
        pw[name] = p
        en = os.environ.get(c.get("enable_env") or "", "")
        if en:
            pw[name + ":enable"] = en
    j = inv.get("jumphost")
    if isinstance(j, dict) and j.get("host"):
        p = os.environ.get(j.get("password_env") or "", "")
        if not p and ask and not j.get("key_file"):
            p = getpass.getpass(f"Jumphost password for {j.get('username')}@{j['host']} (empty = SSH key/agent): ")
        if p:
            pw["jumphost"] = p
    return pw


def _check_jumphost(d):
    """Connect to the jumphost before the scan; an unknown host key is shown and must be confirmed."""
    from .collector import SessionError
    if d.jump is None:
        return
    try:
        d.jump.connect()
    except SessionError as e:
        if e.reason != "hostkey" or "CHANGED" in str(e) or not d.jump.fingerprint or not sys.stdin.isatty():
            sys.exit(str(e))
        print(f"The host key of the jumphost {d.jump.label()} is unknown: {d.jump.fingerprint}")
        if input("Trust this key and store it in data/known_hosts? [y/N] ").strip().lower() not in ("y", "yes", "j", "ja"):
            sys.exit("Aborted.")
        d.jump.trust, d.jump.error = d.jump.fingerprint, None
        try:
            d.jump.connect()
        except SessionError as e2:
            sys.exit(str(e2))


def cmd_discover(a, store, demo_dir=None):
    from .discovery import Discovery
    inv = store.inventory()
    if not inv.get("seeds"):
        sys.exit(f"No seeds in {store.inventory_path}. Template: inventory.example.yaml")
    raw = None if demo_dir else os.path.join(store.data_dir, "raw")
    prev = store.topology() if getattr(a, "quick", False) else None
    from .logs import prune_sessions, session_dir
    sd = session_dir(store.data_dir)
    prune_sessions(sd)

    def progress(msg):
        print(msg)
        log.info("%s", msg)
    log.info("%s scan started from the command line", "Quick" if prev else "Full")
    d = Discovery(inv, _passwords(inv, ask=not demo_dir), demo_dir=demo_dir, raw_dir=raw, progress=progress,
                  previous=prev, data_dir=store.data_dir, log_dir=sd)
    _check_jumphost(d)
    from .discovery import ScanAborted
    try:
        topo = d.run(store.data_dir)
    except ScanAborted as e:
        sys.exit(f"Scan stopped: {e}")
    if not any(n.get("managed") for n in topo["nodes"]):
        sys.exit("No switch reachable – check seeds, credentials and reachability.")
    store.save_topology(topo)
    print(f"Saved: {store.topo_path} ({len(topo['nodes'])} devices, {len(topo['links'])} links, "
          f"{len(topo['errors'])} errors)")
    if raw:
        print(f"Raw switch outputs: {raw}")


def cmd_export(a, store):
    full = store.full()
    if full is None:
        sys.exit("No topology yet – run 'discover' first.")
    if a.format == "drawio":
        from .export_drawio import build
        out = build(full, include_endpoints=a.endpoints, icons=a.icons)
        path = a.output or "topology.drawio"
    else:
        from .export_cml import build
        opts = dict(store.inventory().get("cml") or {})
        if a.endpoints:
            opts["include_endpoints"] = True
        out, notes = build(full, opts)
        for n in notes:
            print("Note:", n)
        path = a.output or "cml-lab.yaml"
    with open(path, "w", encoding="utf-8") as f:
        f.write(out)
    print("Written:", path)


def main(argv=None):
    p = argparse.ArgumentParser(prog="switchtopo", description="YANT – topology diagram for Cisco switches (CDP/LLDP, STP, VTP)")
    p.add_argument("-i", "--inventory", default="inventory.yaml")
    p.add_argument("--data", default="data", help="folder for topology.json / layout.json")
    p.add_argument("-v", "--verbose", action="store_true")
    from . import __version__
    p.add_argument("--version", action="version", version=f"YANT {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    ds = sub.add_parser("discover", help="scan the network via SSH")
    ds.add_argument("--quick", action="store_true",
                    help="quick scan: known switches from the last scan, volatile data only")
    s = sub.add_parser("serve", help="start the web UI")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--no-browser", action="store_true")
    d = sub.add_parser("demo", help="demo with a simulated network")
    d.add_argument("--port", type=int, default=8080)
    d.add_argument("--no-browser", action="store_true")
    e = sub.add_parser("export", help="export to draw.io or CML")
    e.add_argument("format", choices=["drawio", "cml"])
    e.add_argument("-o", "--output")
    e.add_argument("--endpoints", action="store_true", help="include APs/IP phones")
    e.add_argument("--icons", action="store_true", help="Cisco icons (draw.io only)")
    a = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):   # ✓/✗ in the scan log: a console with an old code page must not crash
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.WARNING, format="%(levelname)s %(message)s")

    from .server import serve
    from .logs import setup as setup_logs
    if a.cmd == "demo":
        if not os.path.isdir(os.path.join(DEMO_DIR, "devices")):
            import runpy
            runpy.run_path(os.path.join(DEMO_DIR, "generate_demo.py"), run_name="__main__")
        store = Store(os.path.join(ROOT, "data-demo"), demo_inventory())
        setup_logs(store.data_dir, a.verbose)
        cmd_discover(a, store, demo_dir=DEMO_DIR)
        serve(store, port=a.port, demo_dir=DEMO_DIR, open_browser=not a.no_browser)
        return
    store = Store(a.data, a.inventory)
    if a.cmd in ("discover", "serve"):
        setup_logs(store.data_dir, a.verbose)
    if a.cmd == "discover":
        cmd_discover(a, store)
    elif a.cmd == "serve":
        serve(store, host=a.host, port=a.port, raw_dir=os.path.join(a.data, "raw"), open_browser=not a.no_browser)
    elif a.cmd == "export":
        cmd_export(a, store)


if __name__ == "__main__":
    main()
