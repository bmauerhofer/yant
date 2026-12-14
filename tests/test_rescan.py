"""Re-scan of single devices (with/without neighbours) and the live progress of a scan."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import discovery  # noqa: E402
from switchtopo.collector import DemoSession, SessionError  # noqa: E402
from switchtopo.discovery import Discovery, progress_snapshot, rescan_targets, load_raw  # noqa: E402
from switchtopo.server import _scan_params, ScanJob  # noqa: E402
from switchtopo.store import Store  # noqa: E402

DEMO = os.path.join(ROOT, "demo")


class RescanBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.store = Store(cls.tmp, os.path.join(DEMO, "inventory.demo.yaml"))
        cls.inv, cls.pw = _scan_params(cls.store, {}, DEMO)
        cls.full = Discovery(cls.inv, cls.pw, demo_dir=DEMO, data_dir=cls.tmp).run(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def rescan(self, ids, neighbors=False):
        return Discovery(self.inv, self.pw, demo_dir=DEMO, data_dir=self.tmp).rescan(self.tmp, self.full, ids, neighbors)


class TestRescan(RescanBase):
    def test_raw_saved(self):
        raw = load_raw(self.tmp)
        self.assertIsNotNone(raw)
        self.assertIn("CORE-SW1", {d["hostname"] for d in raw["devices"].values()})

    def test_data_of_another_map_refused(self):
        other = dict(self.full, generated="2020-01-01T00:00:00")
        with self.assertRaisesRegex(RuntimeError, "do not belong to this network map"):
            Discovery(self.inv, self.pw, demo_dir=DEMO, data_dir=self.tmp).rescan(self.tmp, other, ["ACC-SW2"])

    def test_nothing_written_without_a_folder(self):
        with mock.patch.object(Discovery, "save_raw") as m:
            Discovery(self.inv, self.pw, demo_dir=DEMO, progress=lambda x: None).run()
        m.assert_not_called()

    def test_archive_only_after_success(self):
        st = Store(tempfile.mkdtemp(), os.path.join(DEMO, "inventory.demo.yaml"))
        self.addCleanup(shutil.rmtree, st.data_dir, True)

        def scan(**k):
            DemoSession._calls.clear()
            job = ScanJob()
            self.assertTrue(job.start(st, dict(self.inv, **k), self.pw, DEMO, None, archive="Old map"))
            for _ in range(600):
                if not job.running:
                    return job.status()
                time.sleep(0.05)
            self.fail("not finished")
        st.save_topology(dict(self.full, generated="2026-01-01T00:00:00"))
        self.assertTrue(scan(seeds=["10.99.99.99"], scope=["10.99.99.0/24"])["error"])
        self.assertEqual((st.archives(), st.topology()["generated"]), ([], "2026-01-01T00:00:00"))      # nothing moved
        self.assertFalse(scan().get("error"))
        self.assertEqual([(a["name"], a["generated"]) for a in st.archives()], [("Old map", "2026-01-01T00:00:00")])
        self.assertEqual(load_raw(st.data_dir)["generated"], st.topology()["generated"])

    def test_targets(self):
        ids = [t["id"] for t in rescan_targets(self.full, ["ACC-SW2"])]
        self.assertEqual(ids, ["ACC-SW2"])
        nb = [t["id"] for t in rescan_targets(self.full, ["ACC-SW2"], neighbors=True)]
        self.assertIn("CORE-SW1", nb)
        self.assertIn("CORE-SW2", nb)
        # APs, unmanaged / inferred devices and devices without an IP are never polled
        for t in rescan_targets(self.full, [n["id"] for n in self.full["nodes"]]):
            self.assertTrue(t.get("ip"))
            self.assertNotEqual(t.get("type"), "ap")
            self.assertFalse(str(t["id"]).startswith("inf:"))

    def test_single_device(self):
        DemoSession.logins = 0
        t = self.rescan(["ACC-SW2"])
        self.assertLessEqual(DemoSession.logins, 2)                 # only the selected device is polled
        self.assertEqual(t["last_rescan"]["ids"], ["ACC-SW2"])
        self.assertEqual(t["generated"], self.full["generated"])    # still the date of the full scan
        n = {x["id"]: x for x in t["nodes"]}
        self.assertIn("rescanned_at", n["ACC-SW2"])
        self.assertNotIn("rescanned_at", n["CORE-SW1"])
        # same devices and links as the full scan
        self.assertEqual({x["id"] for x in t["nodes"]}, {x["id"] for x in self.full["nodes"]})
        self.assertEqual(sorted(l["id"] for l in t["links"]), sorted(l["id"] for l in self.full["links"]))
        # Nexus keeps its NX-OS driver although no CDP hint is available
        self.assertEqual(n["DC-N9K-1"]["driver"], "cisco_nxos")

    def test_with_neighbours(self):
        t = self.rescan(["ACC-SW2"], neighbors=True)
        self.assertIn("CORE-SW1", t["last_rescan"]["ids"])
        self.assertIn("CORE-SW2", t["last_rescan"]["ids"])

    def test_failure_keeps_data(self):
        orig = DemoSession.__enter__

        def enter(s):
            if s.host == "10.0.0.12":
                raise SessionError("10.0.0.12: timeout (test)", "timeout")
            return orig(s)
        with mock.patch.object(DemoSession, "__enter__", enter):
            t = self.rescan(["ACC-SW2"])
        n = {x["id"]: x for x in t["nodes"]}
        self.assertEqual(t["last_rescan"]["failed"], ["ACC-SW2"])
        self.assertTrue(n["ACC-SW2"].get("managed"))             # previous data is still shown
        self.assertIn("rescan_failed", n["ACC-SW2"])
        old = {x["id"]: x for x in self.full["nodes"]}["ACC-SW2"]
        self.assertEqual(n["ACC-SW2"]["serials"] if "serials" in old else None, old.get("serials"))

    def test_nothing_to_do(self):
        ap = next(n["id"] for n in self.full["nodes"] if n.get("type") == "ap")
        with self.assertRaises(RuntimeError):
            self.rescan([ap])


class TestProgress(RescanBase):
    def test_snapshot(self):
        self.assertIsNone(progress_snapshot(None))
        d = Discovery(self.inv, self.pw, demo_dir=DEMO, data_dir=self.tmp)
        s = progress_snapshot(d)
        self.assertEqual((s["submitted"], s["finished"], s["active"]), (0, 0, []))
        d.run(self.tmp)
        s = progress_snapshot(d)
        self.assertGreater(s["submitted"], 5)
        self.assertEqual(s["submitted"], s["finished"])
        self.assertEqual(s["active"], [])

    def test_job(self):
        job = ScanJob()
        self.store.save_topology(self.full, relayout=False)
        self.assertTrue(job.start_rescan(self.store, self.inv, self.pw, DEMO, ["ACC-SW3"]))
        self.assertFalse(job.start_rescan(self.store, self.inv, self.pw, DEMO, ["ACC-SW3"]))   # one job at a time
        for _ in range(300):
            if not job.running:
                break
            time.sleep(0.05)
        st = job.status()
        self.assertIsNone(st["error"], st["log"][-3:])
        self.assertEqual(st["kind"], "rescan")
        self.assertIn("progress", st)
        saved = self.store.topology()
        self.assertEqual(saved["last_rescan"]["ids"], ["ACC-SW3"])


if __name__ == "__main__":
    unittest.main()


class TestFixedLoginIp(unittest.TestCase):
    """'Login IP for the next scan' (devices: in inventory.yaml) is used in every scan mode."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        shutil.copy(os.path.join(DEMO, "inventory.demo.yaml"), os.path.join(self.tmp, "inv.yaml"))
        self.store = Store(self.tmp, os.path.join(self.tmp, "inv.yaml"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, body, previous=None):
        inv, pw = _scan_params(self.store, body, DEMO)
        return Discovery(inv, pw, demo_dir=DEMO, data_dir=self.tmp, previous=previous).run(self.tmp)

    def node(self, t, nid):
        return next(n for n in t["nodes"] if n["id"] == nid)

    def test_ip_list_mode(self):
        from switchtopo.server import _set_device_ip
        body = {"scan_mode": "ips", "targets": "10.0.0.2, 10.0.0.3"}
        t = self.scan(body)
        self.assertEqual(self.node(t, "ACC-SW1")["access"]["status"], "not_listed")
        _set_device_ip(self.store, "ACC-SW1", "10.0.0.11")
        for prev in (None, t):
            n = self.node(self.scan(body, prev), "ACC-SW1")
            self.assertTrue(n.get("managed"))
            self.assertEqual(n["ip"], "10.0.0.11")

    def test_hop_limit(self):
        from switchtopo.server import _set_device_ip
        body = {"seeds": "10.0.0.2", "max_hops": 1}
        t = self.scan(body)
        self.assertEqual(self.node(t, "DC-N9K-2")["access"]["status"], "hop_limit")   # 2 hops from the seed
        _set_device_ip(self.store, "DC-N9K-2", "10.0.0.32")
        t2 = self.scan(body)
        self.assertTrue(self.node(t2, "DC-N9K-2").get("managed"))
        self.assertEqual(self.node(t2, "ACC-SW5")["access"]["status"], "hop_limit")   # the others stay cut off

    def test_rescan_uses_fixed_ip(self):
        from switchtopo.server import _set_device_ip
        t = self.scan({})
        self.store.save_topology(t, relayout=False)
        _set_device_ip(self.store, "DIST-SVL", "10.0.0.5")
        inv, pw = _scan_params(self.store, {}, DEMO)
        t2 = Discovery(inv, pw, demo_dir=DEMO, data_dir=self.tmp).rescan(self.tmp, t, ["DIST-SVL"])
        self.assertEqual(self.node(t2, "DIST-SVL")["ip"], "10.0.0.5")
        self.assertEqual(t2["last_rescan"]["ids"], ["DIST-SVL"])
