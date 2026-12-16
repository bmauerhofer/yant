"""A seed that is no Cisco device: the scan stops (only seed) or warns and continues (several seeds)."""
import os
import shutil
import tempfile
import unittest

import yaml

from switchtopo.collector import DemoSession, slug
from switchtopo.discovery import Discovery, ScanAborted
from switchtopo.parsers import version_vendor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INV = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
OTHER = "10.0.0.250"         # invented switch of another vendor
ARUBA = """-----------------------------------------------------------------------------
ArubaOS-CX
(c) Copyright 2017-2024 Hewlett Packard Enterprise Development LP
-----------------------------------------------------------------------------
Version      : FL.10.13.1000
Build Date   : 2024-01-01 00:00:00 UTC
"""


class Vendor(unittest.TestCase):
    def test_cisco(self):
        self.assertEqual(version_vendor("Cisco IOS XE Software, Version 17.09.04a"), "cisco")
        self.assertEqual(version_vendor("Cisco Nexus Operating System (NX-OS) Software"), "cisco")
        self.assertEqual(version_vendor("Active-image: flash://image.bin", "Device ID: SW1"), "cisco")   # CDP answers

    def test_other_vendors(self):
        self.assertEqual(version_vendor(ARUBA), "ArubaOS-CX")
        self.assertEqual(version_vendor("Hostname: sw1\nModel: EX3400-48P\nJunos: 23.4R1"), "Juniper JUNOS")
        self.assertEqual(version_vendor("Huawei Versatile Routing Platform Software\nVRP (R) software"), "Huawei VRP")
        self.assertEqual(version_vendor("Something else\nv1"), "unknown output 'Something else'")

    def test_no_answer_says_nothing(self):
        self.assertIsNone(version_vendor(""))
        self.assertIsNone(version_vendor("% Error: Timed-out reading channel"))


class Seed(unittest.TestCase):
    def setUp(self):
        DemoSession._calls.clear()
        self.tmp = tempfile.mkdtemp()
        shutil.copytree(os.path.join(ROOT, "demo", "devices"), os.path.join(self.tmp, "devices"))
        d = os.path.join(self.tmp, "devices", OTHER)
        os.makedirs(d)
        open(os.path.join(d, "_hostname.txt"), "w").write("SW-OTHER-01")
        open(os.path.join(d, slug("show version")), "w").write(ARUBA)
        open(os.path.join(d, slug("show cdp neighbors detail")), "w").write("Invalid input: cdp\n")

    def tearDown(self):
        DemoSession._calls.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, seeds):
        msgs = []
        disc = Discovery(dict(INV, seeds=seeds), demo_dir=self.tmp, progress=msgs.append)
        return disc, msgs

    def test_only_seed_not_cisco_stops(self):
        disc, msgs = self.scan([OTHER])
        with self.assertRaises(ScanAborted) as cm:
            disc.run()
        self.assertIn(f"Seed {OTHER} is not a Cisco device (show version: ArubaOS-CX)", str(cm.exception))
        self.assertIn("choose a Cisco switch as seed", str(cm.exception))
        cmds = [c for (dd, c) in DemoSession._calls if dd.endswith(OTHER)]
        self.assertNotIn("show interfaces", cmds)          # stopped right after the first commands

    def test_second_seed_not_cisco_warns(self):
        disc, msgs = self.scan(["10.0.0.2", OTHER])
        topo = disc.run()
        self.assertIn(f"  ⚠ Seed {OTHER} is not a Cisco device (show version: ArubaOS-CX) – not polled", msgs)
        self.assertIn(f"⚠ 1 device(s) of other vendors not polled: SW-OTHER-01 (ArubaOS-CX)", msgs)
        self.assertGreater(len([n for n in topo["nodes"] if n.get("managed")]), 5)
        err = next(e for e in topo["errors"] if e["ip"] == OTHER)
        self.assertEqual(err["reason"], "vendor")

    def test_neighbour_not_cisco_skipped(self):
        """A neighbour of another vendor: one warning, no further commands, the scan goes on."""
        d = os.path.join(self.tmp, "devices", OTHER)
        disc, msgs = self.scan(["10.0.0.2"])
        disc._seed_ips = set()
        from switchtopo.discovery import NotCisco
        disc.collect = lambda ip, early=None, host=None: (_ for _ in ()).throw(NotCisco("ArubaOS-CX", "SW-OTHER-01"))
        disc.inv = dict(disc.inv, probe_timeout=0)
        self.assertIsNone(disc._safe_collect(("SW-OTHER-01", [OTHER])))
        self.assertIn(f"  ⚠ SW-OTHER-01 ({OTHER}) is not a Cisco device (show version: ArubaOS-CX) – not polled", msgs)
        self.assertFalse(disc.aborted)
        self.assertEqual(disc.errors[-1]["reason"], "vendor")

    def test_stop_summarised(self):
        """After a stop the devices still in the queue are summed up in one line, not one line each."""
        disc, msgs = self.scan([OTHER])
        with self.assertRaises(ScanAborted):
            disc.run()
        self.assertFalse(any(m.endswith(": scan cancelled") for m in msgs))
        self.assertFalse(any("queued, seen by" in m for m in msgs[msgs.index(next(m for m in msgs if m.startswith("STOPPED"))):]))

    def test_cisco_seed_unchanged(self):
        disc, msgs = self.scan(["10.0.0.2"])
        disc.run()
        self.assertFalse(any("not a Cisco device" in m for m in msgs))


if __name__ == "__main__":
    unittest.main()
