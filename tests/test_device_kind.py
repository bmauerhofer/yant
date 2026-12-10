"""Device kind (shape + icon in the plan and the draw.io export)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.analysis import device_kind  # noqa: E402
from switchtopo.export_drawio import _style  # noqa: E402


class TestKind(unittest.TestCase):
    def test_kinds(self):
        k = device_kind
        self.assertEqual(k({"type": "switch", "managed": True, "interfaces_ip": {"Vlan10": "10.0.10.2"}}), "sw")
        self.assertEqual(k({"type": "switch", "managed": True, "routing_protos": ["ospf"]}), "l3")
        self.assertEqual(k({"type": "switch", "managed": True,
                            "interfaces_ip": {"Vlan10": "10.0.10.1", "Vlan20": "10.0.20.1"}}), "l3")
        self.assertEqual(k({"type": "switch", "managed": True,
                            "interfaces_ip": {"Vlan10": "10.0.10.2", "GigabitEthernet0/0": "10.9.9.9"}}), "sw")   # mgmt port
        self.assertEqual(k({"type": "switch", "managed": True, "interfaces_ip": {"TenGigabitEthernet1/1/1": "10.255.1.1"}}), "l3")
        # not polled: CDP capability 'Router' is no proof (ip routing is on by default on IOS-XE)
        self.assertEqual(k({"type": "switch", "managed": False, "caps": ["Router", "Switch", "IGMP"]}), "sw")
        for plat in ("ISR4451-X/K9", "C8300-1N1S-6T", "C897VAG-LTE-GA-K9", "cisco C1111-8P", "ASR1001-X", "IR1101-K9"):
            self.assertEqual(k({"type": "switch", "platform": plat}), "router", plat)
        for plat in ("C9500-16X", "C9200L-24P-4G", "WS-C3850-24XS", "N9K-C93180YC-FX"):
            self.assertEqual(k({"type": "switch", "managed": False, "platform": plat}), "sw", plat)
        self.assertEqual(k({"type": "firewall"}), "fw")
        self.assertEqual(k({"type": "gateway"}), "fw")
        self.assertEqual(k({"type": "ap"}), "ap")
        self.assertEqual(k({"type": "unmanaged"}), "unm")
        self.assertEqual(k({"type": "hub"}), "hub")
        self.assertEqual(k({"type": "server"}), "other")

    def test_drawio_shapes(self):
        self.assertIn("arcSize=50", _style("blue", "router"))
        self.assertIn("shape=process", _style("red", "fw"))
        self.assertIn("double=1", _style("blue", "l3"))
        self.assertTrue(_style("blue", "sw").startswith("rounded=1;arcSize=10;"))
        self.assertIn("layer_3_switch", _style("blue", "l3", icons=True))
        self.assertIn("workgroup_switch", _style("blue", "sw", icons=True))


if __name__ == "__main__":
    unittest.main()
