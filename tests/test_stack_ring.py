"""Stack ring: closed / open with different output formats."""
import unittest

from switchtopo import parsers as P
from switchtopo.analysis import analyze_stacks

XE = """Sw#/Port#  Port Status  Neighbor  Cable Length   Link OK   Link Active   Sync OK   #Changes to LinkOK  In Loopback
-------------------------------------------------------------------------------------------------------------------
1/1        OK           2         50cm           Yes       Yes           Yes       1                   No
1/2        OK           3         50cm           Yes       Yes           Yes       1                   No
2/1        OK           3         50cm           Yes       Yes           Yes       1                   No
2/2        OK           1         50cm           Yes       Yes           Yes       1                   No
3/1        OK           1         100cm          Yes       Yes           Yes       2                   No
3/2        OK           2         50cm           Yes       Yes           Yes       1                   No
"""
OLD = """Switch#/  Stack   Neighbor  Cable    Link  Link    Sync  #Changes  In
Port#     Port                       Length   OK    Active  OK    To LinkOK Loopback
          Status
--------  ------  --------  -------- ----  ------  ----  --------  --------
  1/1     Ok      2         50 cm    Yes   Yes     Yes   1         No
  1/2     Ok      2         50 cm    Yes   Yes     Yes   1         No
  2/1     Ok      1         50 cm    Yes   Yes     Yes   1         No
  2/2     Ok      1         50 cm    Yes   Yes     Yes   1         No
"""
ONE_CABLE = """Sw#/Port#  Port Status  Neighbor  Cable Length   Link OK   Link Active   Sync OK   #Changes to LinkOK  In Loopback
-------------------------------------------------------------------------------------------------------------------
1/1        OK           2         50cm           Yes       Yes           Yes       1                   No
1/2        DOWN         None      No cable       No        No            No        0                   No
2/1        DOWN         None      No cable       No        No            No        0                   No
2/2        OK           1         50cm           Yes       Yes           Yes       1                   No
"""
# OK with a neighbor value that is not a plain number (used to cause "ring open")
ODD_NB = XE.replace("OK           2   ", "OK           Sw2 ").replace("OK           3   ", "OK           Sw3 ")


def ring(text, members=None, state="Ready"):
    members = members or sorted({p["member"] for p in P.parse_stack_ports(text)})
    node = {"id": "S", "managed": True, "stack": {
        "type": "stack", "ports": P.parse_stack_ports(text), "svl": None, "dad": [],
        "members": [{"num": m, "role": "Active" if m == 1 else "Standby" if m == 2 else "Member",
                     "state": state if m != 3 else state, "version": "17.9.4"} for m in members]}}
    r = analyze_stacks({"nodes": [node], "links": []})["S"]
    return r["ring_ok"], [w["text"] for w in r["warnings"] if "ring" in w["text"]]


class StackRing(unittest.TestCase):
    def test_closed_iosxe(self):
        self.assertEqual(ring(XE), (True, []))

    def test_closed_old_format(self):
        self.assertEqual(ring(OLD), (True, []))

    def test_closed_neighbor_not_numeric(self):
        self.assertEqual(ring(ODD_NB), (True, []))

    def test_one_cable_is_open(self):
        ok, w = ring(ONE_CABLE)
        self.assertFalse(ok)
        self.assertIn("Member 1 Port 2: DOWN", w[0])
        self.assertNotIn("neighbor None", w[0])

    def test_provisioned_member_ignored(self):
        text = ONE_CABLE.replace("1/2        DOWN         None      No cable       No        No            No ",
                                 "1/2        OK           2         50cm           Yes       Yes           Yes")
        text = text.replace("2/1        DOWN         None      No cable       No        No            No ",
                            "2/1        OK           1         50cm           Yes       Yes           Yes")
        text += "3/1        ABSENT       None      No cable       No        No            No        0                   No\n"
        node_members = [1, 2, 3]
        from switchtopo.analysis import analyze_stacks as A
        node = {"id": "S", "managed": True, "stack": {"type": "stack", "ports": P.parse_stack_ports(text), "svl": None,
                "dad": [], "members": [{"num": 1, "role": "Active", "state": "Ready"},
                                       {"num": 2, "role": "Standby", "state": "Ready"},
                                       {"num": 3, "role": "Member", "state": "Provisioned"}]}}
        self.assertTrue(A({"nodes": [node], "links": []})["S"]["ring_ok"])


if __name__ == "__main__":
    unittest.main()
