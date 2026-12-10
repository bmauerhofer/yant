"""MST: region configuration parser and region mismatch warning."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo import parsers as P  # noqa: E402
from switchtopo.analysis import _mst_region_warnings  # noqa: E402

CFG_A = """Name      [CAMPUS]
Revision  1     Instances configured 3

Instance  Vlans mapped
--------  ---------------------------------------------------------------------
0         1-9,21-4094
1         10-15
2         16-20
-------------------------------------------------------------------------------
"""
CFG_B = CFG_A.replace("Revision  1 ", "Revision  2 ").replace("2         16-20", "2         16-19")


def sw(name, cfg):
    return {"id": name, "managed": True, "stp": {"mode": "mst", "mst_config": P.parse_mst_configuration(cfg)}}


class Mst(unittest.TestCase):
    def test_parse(self):
        c = P.parse_mst_configuration(CFG_A)
        self.assertEqual((c["name"], c["revision"]), ("CAMPUS", 1))
        self.assertEqual(len(c["mapping"]), 3)

    def test_same_region_no_warning(self):
        topo = {"links": [{"a": "A", "b": "B", "a_if": "TenGigabitEthernet1/0/1", "b_if": "TenGigabitEthernet1/0/1"}]}
        self.assertEqual(_mst_region_warnings(topo, [sw("A", CFG_A), sw("B", CFG_A)]), [])

    def test_region_mismatch(self):
        topo = {"links": [{"a": "A", "b": "B", "a_if": "TenGigabitEthernet1/0/1", "b_if": "TenGigabitEthernet1/0/1"}]}
        w = _mst_region_warnings(topo, [sw("A", CFG_A), sw("B", CFG_B)])
        self.assertEqual(len(w), 1)
        self.assertIn("MST region mismatch between A and B", w[0])
        self.assertIn("revision 1 vs. 2", w[0])
        self.assertIn("MST2", w[0])


if __name__ == "__main__":
    unittest.main()
