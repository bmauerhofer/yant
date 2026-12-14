"""Quick scan, filtered outputs, port 22 pre-check."""
import copy
import os
import tempfile
import unittest

import yaml

from switchtopo import parsers as P
from switchtopo.collector import COMMANDS, DemoSession
from switchtopo.discovery import Discovery, _mac_exclude
from switchtopo.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INV_P = os.path.join(ROOT, "demo", "inventory.demo.yaml")
DEMO = os.path.join(ROOT, "demo")
INV = yaml.safe_load(open(INV_P))
DROP = {"timing", "macs", "generated", "poe_history", "tried_ips"}


def clean(x):
    if isinstance(x, dict):
        return {k: clean(v) for k, v in x.items() if k not in DROP}
    if isinstance(x, list):
        return [clean(v) for v in x]
    return x


class FilteredOutputs(unittest.TestCase):
    """Filtered commands give the parser the same as the full output – for every demo device."""

    def test_same_parse(self):
        for ip in sorted(os.listdir(os.path.join(DEMO, "devices"))):
            s = DemoSession(ip, DEMO)
            if not os.path.exists(os.path.join(s.dir, "show_version.txt")):
                continue
            if "NX-OS" in open(os.path.join(s.dir, "show_version.txt")).read():
                continue       # NX-OS: own command set, unfiltered
            DemoSession._calls.clear()
            with self.subTest(ip=ip):
                self.assertEqual(P.parse_stp_detail(s._run(COMMANDS["stp_detail"])),
                                 P.parse_stp_detail(s._run("show spanning-tree detail")))
                DemoSession._calls.clear()      # the filtered call counts as a call (variant '#2')
                filtered = P.parse_show_interfaces(s._run(COMMANDS["interfaces"]))
                DemoSession._calls.clear()
                self.assertEqual(filtered, P.parse_show_interfaces(s._run("show interfaces")))
        DemoSession._calls.clear()

    def test_interfaces_filter_on_real_block(self):
        """Full IOS-XE block of a port: the filter keeps only what the parser needs."""
        import re
        block = """GigabitEthernet1/0/1 is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 7018.a700.0003 (bia 7018.a700.0003)
  Description: PC Office 12
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, loopback not set
  Keepalive set (10 sec)
  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX
  input flow-control is on, output flow-control is unsupported
  ARP type: ARPA, ARP Timeout 04:00:00
  Last input never, output 00:00:01, output hang never
  Last clearing of "show interface" counters never
  Input queue: 0/2000/0/0 (size/max/drops/flushes); Total output drops: 12
  Queueing strategy: fifo
  Output queue: 0/40 (size/max)
  5 minute input rate 2000 bits/sec, 3 packets/sec
  5 minute output rate 18000 bits/sec, 21 packets/sec
     8234221 packets input, 1287383312 bytes, 0 no buffer
     Received 2124 broadcasts (2001 multicasts)
     0 runts, 0 giants, 0 throttles
     3 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored
     0 watchdog, 2001 multicast, 0 pause input
     0 input packets with dribble condition detected
     91239123 packets output, 9123912391 bytes, 0 underruns
     Output 1234 broadcasts (0 multicasts)
     0 output errors, 0 collisions, 1 interface resets
     0 unknown protocol drops
     0 babbles, 0 late collision, 0 deferred
     0 lost carrier, 0 no carrier, 0 pause output
     0 output buffer failures, 0 output buffers swapped out
"""
        rx = re.compile(COMMANDS["interfaces"].split(" | include ", 1)[1])
        kept = "".join(l for l in block.splitlines(True) if rx.search(l))
        self.assertEqual(P.parse_show_interfaces(kept), P.parse_show_interfaces(block))
        self.assertLessEqual(kept.count("\n"), 15)                     # 15 of 31 lines
        self.assertLess(len(kept), len(block) * 0.6)

    def test_mac_exclude_keeps_ap_and_unknown_ports(self):
        d = {"hostname": "SW", "lldp": [], "cdp": [
            {"hostname": "UP", "local_if": "TenGigabitEthernet1/1/1", "capabilities": ["Switch"], "platform": "C9500"},
            {"hostname": "AP", "local_if": "GigabitEthernet1/0/5", "capabilities": ["Trans-Bridge"], "platform": "C9120AXI"}]}
        flt = _mac_exclude(d)
        self.assertNotIn("[", flt)        # '[' makes some IOS-XE releases wait for ']' (session hangs)
        rx = P.ios_regex(flt)
        self.assertTrue(rx.search("  10  0011.2233.4455  DYNAMIC  Te1/1/1"))
        self.assertTrue(rx.search("  10  0011.2233.4455  DYNAMIC  Te1/1/1   "))
        self.assertTrue(rx.search("  10  0011.2233.4455  DYNAMIC  Po3"))
        self.assertFalse(rx.search("  10  0011.2233.4455  DYNAMIC  Gi1/0/5"))     # AP port stays
        self.assertFalse(rx.search("  10  0011.2233.4455  DYNAMIC  Te1/1/10"))    # other port stays
        self.assertFalse(rx.search("  10  0011.2233.4455  DYNAMIC  Te1/1/1/1"))


class QuickScan(unittest.TestCase):
    def scan2(self, mode, prev_mod=None):
        DemoSession._calls.clear()
        t1 = Discovery(INV, demo_dir=DEMO, progress=lambda m: None).run()
        t1["generated"] = "2026-11-24T08:05:00"
        if prev_mod:
            prev_mod(t1)
        st = Store(tempfile.mkdtemp(), INV_P)
        st.save_topology(copy.deepcopy(t1))
        msgs = []
        t2 = Discovery(INV, demo_dir=DEMO, progress=msgs.append,
                       previous=copy.deepcopy(t1) if mode == "quick" else None).run()
        t2["generated"] = "2026-11-24T08:20:30"
        st.save_topology(t2, relayout=False)
        DemoSession._calls.clear()
        return clean(st.full()), t2, msgs

    def test_quick_equals_full(self):
        full, tf, _ = self.scan2("full")
        quick, tq, msgs = self.scan2("quick")
        self.assertEqual(quick, full)
        self.assertEqual(tq["timing"]["mode"], "quick")
        self.assertLess(tq["timing"]["commands_run"], tf["timing"]["commands_run"] - 25)
        self.assertIn("Quick scan: polling 8 known switches right away", msgs)
        self.assertIn("vlan_brief", tq["timing"]["devices"]["ACC-SW1"]["skipped"])
        # transit network IP is not retried in the quick scan
        self.assertEqual(next(n for n in tq["nodes"] if n["id"] == "DIST-SVL")["tried_ips"], [])

    def test_gateway_is_always_read(self):
        def old_gw(t):      # the default route has changed since the last scan, no VLAN has
            n = next(n for n in t["nodes"] if n["id"] == "ACC-SW1")
            self.assertTrue(n["gateways"])
            self.now, n["gateways"] = n["gateways"], ["10.0.0.99"]
        _, t2, _ = self.scan2("quick", old_gw)
        self.assertTrue(t2["timing"]["devices"]["ACC-SW1"]["quick"])
        self.assertEqual(next(n for n in t2["nodes"] if n["id"] == "ACC-SW1")["gateways"], self.now)

    def test_reload_means_full_query(self):
        def older(t):   # at the last scan CORE-SW2 had been up longer than now -> reload in between
            next(n for n in t["nodes"] if n["id"] == "CORE-SW2")["uptime"] = "3 years, 1 week"
        _, t2, msgs = self.scan2("quick", older)
        self.assertTrue(any("↻ CORE-SW2: reload" in m for m in msgs))
        self.assertFalse(t2["timing"]["devices"]["CORE-SW2"]["quick"])
        self.assertIn("vlan_brief", t2["timing"]["devices"]["CORE-SW2"]["commands"])
        self.assertTrue(t2["timing"]["devices"]["CORE-SW1"]["quick"])

    def test_vtp_change_reads_vlans(self):
        def rev(t):
            next(n for n in t["nodes"] if n["id"] == "ACC-SW1")["vtp"]["revision"] = -1
        _, t2, _ = self.scan2("quick", rev)
        self.assertIn("vlan_brief", t2["timing"]["devices"]["ACC-SW1"]["commands"])
        self.assertIn("vlan_brief", t2["timing"]["devices"]["ACC-SW2"]["skipped"])


class Probe(unittest.TestCase):
    def test_probe_skips_ssh(self):
        import switchtopo.discovery as D
        calls = []
        orig = D.probe_ssh
        D.probe_ssh = lambda ip, timeout=3: "timeout"
        try:
            d = Discovery({}, progress=lambda m: None)
            d.collect = lambda ip, early=None: calls.append(ip)
            self.assertIsNone(d._safe_collect(("SW", ["10.9.9.1", "10.9.9.2"])))
        finally:
            D.probe_ssh = orig
        self.assertEqual(calls, [])                                    # no SSH attempt
        self.assertIn("pre-check", d.errors[0]["error"])


if __name__ == "__main__":
    unittest.main()
