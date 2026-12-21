"""Scan mode 'IP addresses': expansion of the list, parameters, crawl without CDP beyond the list."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from switchtopo import scope  # noqa: E402


class TestExpand(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(len(scope.expand(["198.51.100.0/24"])), 254)            # without network/broadcast
        self.assertEqual(scope.expand(["10.0.0.4/31"]), ["10.0.0.4", "10.0.0.5"])
        self.assertEqual(scope.expand("10.0.0.1-3, 10.0.0.2, 10.0.0.9"), ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"])
        self.assertEqual(scope.expand("10.0.0.1-10.0.0.4, !10.0.0.2-3"), ["10.0.0.1", "10.0.0.4"])
        self.assertEqual(len(scope.expand(["198.51.100.0/24", "192.0.2.1-35", "203.0.113.5", "!198.51.100.200-254"])), 235)

    def test_limit(self):
        with self.assertRaises(ValueError):
            scope.expand(["10.0.0.0/16"])
        self.assertEqual(len(scope.expand(["10.0.0.0/20"])), 4094)


class TestParams(unittest.TestCase):
    def _store(self, inv):
        class St:
            inventory_path = "/nonexistent"

            def inventory(self):
                return dict(inv)
        return St()

    def test_ip_mode(self):
        from switchtopo.server import _scan_params
        st = self._store({"seeds": ["10.0.0.2"], "credentials": [{"name": "default", "username": "x"}]})
        inv, _ = _scan_params(st, {"scan_mode": "ips", "targets": "10.0.0.0/28, !10.0.0.5", "target_neighbors": True,
                                   "password": "p"}, None)
        self.assertEqual((inv["scan_mode"], inv["targets"], inv["target_neighbors"]), ("ips", ["10.0.0.0/28", "!10.0.0.5"], True))
        for bad, why in (("10.0.0.300", "Invalid entry"), ("!10.0.0.0/24", "at least one"), ("10.0.0.0/8", "at most"),
                         ("10.0.0.1, !10.0.0.1", "no address")):
            with self.assertRaises(ValueError) as c:
                _scan_params(st, {"scan_mode": "ips", "targets": bad, "password": "p"}, None)
            self.assertIn(why, str(c.exception))
        # CDP mode still needs a seed
        with self.assertRaises(ValueError):
            _scan_params(self._store({}), {"scan_mode": "cdp", "seeds": "", "username": "u", "password": "p"}, None)


class TestDemoIpMode(unittest.TestCase):
    def test_only_listed(self):
        from test_routing import demo_topo
        t, _ = demo_topo(scan_mode="ips", targets=["10.0.0.2", "10.0.0.11-13", "10.0.0.20"])
        managed = sorted(n["id"] for n in t["nodes"] if n.get("managed"))
        self.assertEqual(managed, ["ACC-SW1", "ACC-SW2", "ACC-SW3", "CORE-SW1", "WLC-9800"])   # C9800: polled
        nodes = {n["id"]: n for n in t["nodes"]}
        self.assertEqual(nodes["CORE-SW2"]["access"]["status"], "not_listed")
        self.assertNotIn("Router 10.0.0.3", nodes)        # OSPF neighbour = the unpolled CORE-SW2, not a 2nd box
        self.assertEqual((t["scan_mode"], t["sweep"]["targets"], t["sweep"]["ssh"]), ("ips", 5, 5))
        self.assertIsNone(t["max_hops"])
        self.assertEqual(t["scope"], [])

    def test_neighbours_one_hop(self):
        from test_routing import demo_topo
        t, _ = demo_topo(scan_mode="ips", targets=["10.0.0.11"], target_neighbors=True)
        managed = sorted(n["id"] for n in t["nodes"] if n.get("managed"))
        self.assertEqual(managed, ["ACC-SW1", "CORE-SW1", "CORE-SW2"])
        self.assertEqual({n["id"]: (n.get("access") or {}).get("status") for n in t["nodes"]}["ACC-SW2"], "not_listed")


if __name__ == "__main__":
    unittest.main()
