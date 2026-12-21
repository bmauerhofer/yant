"""Scan scope with ranges/single IPs/exclusions and the hop limit (shortest path from the seed)."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo import scope  # noqa: E402
from switchtopo.collector import DemoSession, slug  # noqa: E402
from switchtopo.discovery import Discovery, max_hops  # noqa: E402

from tests.test_gateway_neighbor import cdp, ipbrief, version  # noqa: E402


class TestScope(unittest.TestCase):
    def test_split(self):
        self.assertEqual(scope.split("198.51.100.0/24, 198.51.100.1 - 35;198.51.100.32\n! 198.51.100.5"),
                         ["198.51.100.0/24", "198.51.100.1-35", "198.51.100.32", "!198.51.100.5"])
        self.assertEqual(scope.split(["10.0.0.0/8", "10.1.1.1-9"]), ["10.0.0.0/8", "10.1.1.1-9"])

    def test_forms(self):
        s = ["198.51.100.0/24"]
        self.assertTrue(scope.contains("198.51.100.200", s))
        self.assertFalse(scope.contains("198.51.101.1", s))
        s = ["198.51.100.1-35"]
        self.assertTrue(scope.contains("198.51.100.1", s))
        self.assertTrue(scope.contains("198.51.100.35", s))
        self.assertFalse(scope.contains("198.51.100.36", s))
        self.assertFalse(scope.contains("198.51.100.0", s))
        s = ["198.51.100.250-198.51.101.5"]
        self.assertTrue(scope.contains("198.51.101.3", s))
        self.assertFalse(scope.contains("198.51.101.6", s))

    def test_user_example(self):
        s = scope.split("198.51.100.2-9,198.51.100.32")
        self.assertEqual([ip for ip in (f"198.51.100.{i}" for i in range(0, 40)) if scope.contains(ip, s)],
                         [f"198.51.100.{i}" for i in range(2, 10)] + ["198.51.100.32"])

    def test_exclusions(self):
        s = ["198.51.0.0/16", "!198.51.99.0/24", "!198.51.1.7"]
        self.assertTrue(scope.contains("198.51.5.1", s))
        self.assertFalse(scope.contains("198.51.99.4", s))
        self.assertFalse(scope.contains("198.51.1.7", s))
        self.assertTrue(scope.contains("198.51.1.8", s))
        only_excl = ["!192.168.0.0/16"]           # only exclusions: everything else
        self.assertTrue(scope.contains("10.1.1.1", only_excl))
        self.assertFalse(scope.contains("192.168.1.1", only_excl))

    def test_empty_and_invalid_ip(self):
        self.assertTrue(scope.contains("1.2.3.4", []))
        self.assertTrue(scope.contains("1.2.3.4", None))
        self.assertFalse(scope.contains("SW-A", ["10.0.0.0/8"]))

    def test_validate(self):
        self.assertEqual(scope.validate(["10.0.0.0/16", "!10.0.9.0/24", "10.1.1.1-5", "10.2.2.2"]),
                         ["10.0.0.0/16", "!10.0.9.0/24", "10.1.1.1-5", "10.2.2.2"])
        for bad in ("198.51.100.35-1", "198.51.100.1-300", "198.51.100.0/33", "198.51.10", "10.0.0.9-10.0.0.1", "abc", "!"):
            with self.assertRaises(ValueError, msg=bad) as cm:
                scope.validate([bad])
            self.assertIn("198.51.100.1-35", str(cm.exception))

    def test_server_validation(self):
        from switchtopo.server import _scan_params

        class Store:
            def inventory(self):
                return {"seeds": ["10.0.0.1"]}
        inv, _ = _scan_params(Store(), {"seeds": "10.0.0.1", "scope": "10.0.0.0/16, ! 10.0.9.0/24, 10.1.1.1 - 9",
                                        "max_hops": "3", "username": "u", "password": "p"}, None)
        self.assertEqual(inv["scope"], ["10.0.0.0/16", "!10.0.9.0/24", "10.1.1.1-9"])
        self.assertEqual(inv["max_depth"], 3)
        inv, _ = _scan_params(Store(), {"seeds": "10.0.0.1", "max_hops": "", "username": "u", "password": "p"}, None)
        self.assertIsNone(inv["max_depth"])
        for bad in ("-1", "x", "100"):
            with self.assertRaises(ValueError):
                _scan_params(Store(), {"seeds": "10.0.0.1", "max_hops": bad, "username": "u", "password": "p"}, None)
        with self.assertRaises(ValueError):
            _scan_params(Store(), {"seeds": "10.0.0.1", "scope": "10.0.0.1-0", "username": "u", "password": "p"}, None)

    def test_max_hops(self):
        self.assertIsNone(max_hops({}))
        self.assertIsNone(max_hops({"max_depth": None}))
        self.assertIsNone(max_hops({"max_depth": ""}))
        self.assertEqual(max_hops({"max_depth": 4}), 4)
        self.assertEqual(max_hops({"max_depth": "0"}), 0)


# ring: S – A – B – C – D – S   (A, B, C answer fast, D slowly)
#        hops by the shortest path: S 0, A 1, D 1, B 2, C 2, plus E behind C: 3
IPS = {"S": "10.1.0.1", "A": "10.1.0.2", "B": "10.1.0.3", "C": "10.1.0.4", "D": "10.1.0.5", "E": "10.1.0.6"}
EDGES = [("S", "A"), ("A", "B"), ("B", "C"), ("C", "D"), ("D", "S"), ("C", "E")]
SLOW = {"D"}


class Ring:
    def __init__(self):
        self.dir = tempfile.mkdtemp()
        DemoSession._calls.clear()
        port = {}
        for x, y in EDGES:
            for a, b in ((x, y), (y, x)):
                pa = port.setdefault(a, {})
                pa[b] = f"GigabitEthernet1/0/{len(pa) + 1}"
        for h, ip in IPS.items():
            text = "".join(cdp(f"SW-{n}", IPS[n], "cisco C9300-24P", "Switch IGMP", port[h][n], port[n][h])
                           for n in port[h])
            self.write(ip, {"show version": version(f"SW-{h}"), "_hostname": f"SW-{h}",
                            "show cdp neighbors detail": text,
                            "show ip interface brief": ipbrief([("Vlan1", ip)])})

    def write(self, ip, files):
        d = os.path.join(self.dir, "devices", ip)
        os.makedirs(d, exist_ok=True)
        for cmd, txt in files.items():
            name = "_hostname.txt" if cmd == "_hostname" else slug(cmd)
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(txt)

    def scan(self, **inv):
        base = {"seeds": [IPS["S"]], "probe_timeout": 0, "workers": 4}
        base.update(inv)
        d = Discovery(base, {}, demo_dir=self.dir, progress=lambda m: None)
        return d.run(os.path.join(self.dir, "data")), d

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class TestHopLimit(unittest.TestCase):
    def setUp(self):
        self.ring = Ring()
        self.orig = DemoSession.run
        slow_ips = {IPS[h] for h in SLOW}

        def run(s, cmd):
            if s.host in slow_ips and cmd == "show version":
                time.sleep(0.4)     # D answers late: C is found first via S-A-B-C (3 hops)
            return self.orig(s, cmd)
        DemoSession.run = run

    def tearDown(self):
        DemoSession.run = self.orig
        self.ring.close()
        DemoSession._calls.clear()

    def depths(self, topo):
        return {n["id"]: n.get("depth") for n in topo["nodes"] if n.get("managed")}

    def test_shortest_path_without_limit(self):
        topo, _ = self.ring.scan()
        self.assertEqual(self.depths(topo), {"SW-S": 0, "SW-A": 1, "SW-D": 1, "SW-B": 2, "SW-C": 2, "SW-E": 3})

    def test_limit_uses_shortest_path(self):
        # with the first path found C would be hop 3 and E (hop 3 via D) would be cut off
        topo, _ = self.ring.scan(max_depth=3)
        self.assertEqual(self.depths(topo)["SW-C"], 2)
        self.assertEqual(self.depths(topo)["SW-E"], 3)

    def test_limit_cuts_and_marks(self):
        topo, _ = self.ring.scan(max_depth=1)
        n = {x["id"]: x for x in topo["nodes"]}
        self.assertEqual(set(self.depths(topo)), {"SW-S", "SW-A", "SW-D"})
        for h in ("SW-B", "SW-C"):
            self.assertFalse(n[h].get("managed"))
            self.assertEqual(n[h]["access"]["status"], "hop_limit")
            self.assertIn("Max. hops", n[h]["access"]["hint"])
        self.assertNotIn("SW-E", n)       # behind the limit: not visible at all

    def test_limit_zero_only_seed(self):
        topo, _ = self.ring.scan(max_depth=0)
        self.assertEqual(set(self.depths(topo)), {"SW-S"})

    def test_scope_range_and_exclusion(self):
        topo, _ = self.ring.scan(scope=["10.1.0.1-4", "!10.1.0.3"])
        n = {x["id"]: x for x in topo["nodes"]}
        self.assertEqual(set(self.depths(topo)), {"SW-S", "SW-A"})
        self.assertEqual(n["SW-B"]["access"]["status"], "out_of_scope")      # excluded
        self.assertEqual(n["SW-D"]["access"]["status"], "out_of_scope")      # outside the range
        self.assertNotIn("SW-C", n)    # only reachable via B or D


if __name__ == "__main__":
    unittest.main()
