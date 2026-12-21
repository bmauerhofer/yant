"""View "Redundancy" (uplinks towards the core) and device notes (inventory.yaml 'notes:')."""
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import views  # noqa: E402
from switchtopo.server import _inventory_table, _set_device_note  # noqa: E402
from switchtopo.store import Store, device_notes  # noqa: E402


def link(i, a, a_if, b, b_if, members=None):
    return {"id": i, "a": a, "a_if": a_if, "b": b, "b_if": b_if,
            "members": members or [[a_if, b_if]]}


def net():
    sw = lambda i, managed=True, **k: dict({"id": i, "hostname": i, "type": "switch", "managed": managed}, **k)
    nodes = [sw("CORE1"), sw("CORE2"), sw("ACC-OK"), sw("ACC-ONE"), sw("ACC-DEV"), sw("ACC-STK"), sw("ACC-CHAIN"),
             sw("CORE-STK"), sw("OLD", managed=False, access={"status": "auth"}), sw("ISLAND")]
    links = [
        link("l1", "ACC-OK", "Te1/1/1", "CORE1", "Te1/0/1"), link("l2", "ACC-OK", "Te1/1/2", "CORE2", "Te1/0/1"),
        link("l3", "ACC-ONE", "Te1/1/1", "CORE1", "Te1/0/2"),
        link("l4", "ACC-DEV", "Port-channel1", "CORE1", "Port-channel5",
             members=[["Te1/1/1", "Te1/0/3"], ["Te1/1/2", "Te1/0/4"]]),
        link("l5", "ACC-STK", "Te1/1/1", "CORE-STK", "Te1/0/1"), link("l6", "ACC-STK", "Te2/1/1", "CORE-STK", "Te2/0/1"),
        link("l7", "ACC-CHAIN", "Gi1/0/48", "ACC-ONE", "Gi1/0/48"),
        link("l8", "OLD", "Gi1/0/1", "CORE2", "Gi1/0/9"),
        link("l9", "CORE1", "Te1/0/48", "CORE2", "Te1/0/48"),
    ]
    tiers = {"CORE1": 1, "CORE2": 1, "CORE-STK": 1, "ACC-OK": 3, "ACC-ONE": 3, "ACC-DEV": 3, "ACC-STK": 3,
             "ACC-CHAIN": 3, "OLD": 3.5, "ISLAND": 3}
    kinds = {n["id"]: "sw" for n in nodes}
    stacks = {"CORE-STK": {"type": "stack", "members": [{"num": 1}, {"num": 2}]},
              "ACC-STK": {"type": "stack", "members": [{"num": 1}, {"num": 2}]}}
    return {"nodes": nodes, "links": links}, kinds, tiers, stacks


class TestRedundancy(unittest.TestCase):
    def setUp(self):
        t, k, ti, st = net()
        self.r = views.analyze_redundancy(t, k, ti, st)
        self.rows = {x["node"]: x for x in self.r["rows"]}

    def test_status(self):
        s = {k: v["status"] for k, v in self.rows.items()}
        self.assertEqual(s["ACC-OK"], "ok")
        self.assertEqual(s["ACC-ONE"], "single")
        self.assertEqual(s["ACC-DEV"], "one_device")          # port-channel: 2 links, one device
        self.assertEqual(s["ACC-STK"], "ok")                  # two members of the upstream stack
        self.assertEqual(s["ACC-CHAIN"], "single")            # daisy chain: its uplink is the access neighbour
        self.assertEqual(s["OLD"], "unknown")
        self.assertEqual(s["ISLAND"], "none")
        self.assertNotIn("CORE1", s)

    def test_details_and_findings(self):
        self.assertEqual(self.rows["ACC-DEV"]["phys"], 2)
        self.assertEqual(self.rows["ACC-STK"]["local_members"], [1, 2])
        self.assertEqual(self.rows["ACC-CHAIN"]["devices"], ["ACC-ONE"])
        lv = {i["nodes"][0]: i["level"] for i in self.r["issues"]}
        self.assertEqual(lv["ACC-ONE"], "warn")
        self.assertEqual(lv["ACC-DEV"], "warn")       # a second core exists: redundancy would be possible
        self.assertNotIn("OLD", lv)
        self.assertNotIn("ISLAND", lv)
        self.assertIn("only one uplink", next(i["text"] for i in self.r["issues"] if i["nodes"][0] == "ACC-ONE"))
        self.assertEqual(self.r["counts"]["warn"], 3)

    def test_one_core_only_is_info(self):
        t, k, ti, st = net()
        t["nodes"] = [n for n in t["nodes"] if n["id"] in ("CORE1", "ACC-DEV")]
        t["links"] = [l for l in t["links"] if l["id"] == "l4"]
        r = views.analyze_redundancy(t, k, ti, st)
        self.assertEqual(r["issues"][0]["level"], "info")

    def test_no_core(self):
        t, k, _, st = net()
        r = views.analyze_redundancy(t, k, {}, st)
        self.assertEqual((r["rows"], r["have"]), ([], False))


class TestTwoCores(unittest.TestCase):
    """Router (tier 0) – SW-A – SW-B – CORE (tier 1): two cores that are not linked to each other. A chain, no ring."""
    def run_net(self, extra=()):
        ids = ["RTR", "SW-A", "SW-B", "CORE"]
        nodes = [{"id": i, "hostname": i, "type": "switch", "managed": i != "RTR"} for i in ids]
        pairs = [("RTR", "SW-A"), ("SW-A", "SW-B"), ("SW-B", "CORE")] + list(extra)
        links = [link(f"l{n}", a, f"Gi1/0/{n}", b, f"Gi1/0/{n + 20}") for n, (a, b) in enumerate(pairs, 1)]
        kinds = {"RTR": "router", "SW-A": "sw", "SW-B": "sw", "CORE": "l3"}
        r = views.analyze_redundancy({"nodes": nodes, "links": links}, kinds, {"RTR": 0, "CORE": 1, "SW-A": 3, "SW-B": 3})
        return r, {x["node"]: x for x in r["rows"]}

    def test_chain_between_two_cores_is_no_ring(self):
        r, rows = self.run_net()
        self.assertEqual(rows["SW-A"]["status"], "single")
        self.assertEqual(rows["SW-B"]["status"], "single")
        self.assertNotIn("backup", rows["SW-A"])
        self.assertNotIn("backup", rows["SW-B"])
        self.assertEqual(r["summary"].get("ring"), None)
        # each keeps its own core: nobody else is cut off with it
        self.assertEqual((rows["SW-A"]["cuts"], rows["SW-B"]["cuts"]), ([], []))

    def test_linked_cores_make_a_ring(self):
        r, rows = self.run_net(extra=[("RTR", "CORE")])
        self.assertEqual(rows["SW-A"]["status"], "ring")
        self.assertEqual(rows["SW-B"]["status"], "ring")


class TestRing(unittest.TestCase):
    """Gateway – SW1; ring SW1-SW2-SW3-SW4-SW5-SW6-SW1; stubs SW1-SW12-SW11 and SW2-SW13."""
    def run_net(self, drop=(), kinds=None, extra=()):
        ids = ["GW", "SW1", "SW2", "SW3", "SW4", "SW5", "SW6", "SW11", "SW12", "SW13"]
        nodes = [{"id": i, "hostname": i, "type": "switch", "managed": i != "GW"} for i in ids]
        pairs = [("GW", "SW1"), ("SW1", "SW2"), ("SW2", "SW3"), ("SW3", "SW4"), ("SW4", "SW5"), ("SW5", "SW6"),
                 ("SW6", "SW1"), ("SW1", "SW12"), ("SW12", "SW11"), ("SW2", "SW13")] + list(extra)
        links = [link(f"{a}-{b}", a, f"Gi1/0/{n}", b, f"Gi1/0/{n + 20}") for n, (a, b) in enumerate(pairs, 1)
                 if (a, b) not in drop]
        k = dict({i: "sw" for i in ids}, GW="fw", **(kinds or {}))
        r = views.analyze_redundancy({"nodes": nodes, "links": links}, k, dict({i: 3 for i in ids}, GW=0), {})
        return r, {x["node"]: x for x in r["rows"]}

    def test_ring_is_redundant(self):
        r, rows = self.run_net()
        s = {k: v["status"] for k, v in rows.items()}
        self.assertEqual({i: s[i] for i in ("SW2", "SW3", "SW5", "SW6")}, dict.fromkeys(("SW2", "SW3", "SW5", "SW6"), "ring"))
        self.assertEqual(s["SW4"], "ok")
        self.assertEqual({i: s[i] for i in ("SW1", "SW11", "SW12", "SW13")}, dict.fromkeys(("SW1", "SW11", "SW12", "SW13"), "single"))
        self.assertEqual(rows["SW2"]["backup"], ["SW2", "SW3", "SW4", "SW5", "SW6", "SW1", "GW"])
        self.assertIn("together with SW11", rows["SW12"]["text"])
        one = [i["nodes"][0] for i in r["issues"] if "only one uplink" in i["text"]]
        self.assertEqual(sorted(one), ["SW1", "SW11", "SW12", "SW13"])

    def test_device_failure(self):
        r, _ = self.run_net()
        spof = [i for i in r["issues"] if "single point of failure" in i["text"]]
        self.assertEqual([(i["nodes"], i["level"]) for i in spof], [(["SW1"], "info")])
        self.assertIn("8 devices are cut off", spof[0]["text"])

    def test_open_ring(self):
        r, rows = self.run_net(drop={("SW4", "SW5")})
        self.assertNotIn("ring", {x["status"] for x in r["rows"]})
        self.assertEqual(rows["SW4"]["status"], "single")

    def test_wlc_is_no_way_for_others(self):
        _, rows = self.run_net(drop={("SW3", "SW4")}, kinds={"SW4": "wlc"}, extra=[("SW4", "SW13")])
        self.assertEqual(rows["SW13"]["status"], "single")       # SW13 and SW5 share only a WLC
        self.assertEqual(rows["SW5"]["status"], "single")


class TestNotes(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.inv = os.path.join(self.d, "inventory.yaml")
        with open(self.inv, "w", encoding="utf-8") as f:
            f.write("# my comment\nseeds:\n  - 10.0.0.1\n")
        self.st = Store(os.path.join(self.d, "data"), self.inv)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_set_and_remove(self):
        r = _set_device_note(self.st, "ACC-SW1", "  Rack 2.14\nTausch Q2  ")
        self.assertEqual(r["note"]["text"], "Rack 2.14\nTausch Q2")
        inv = self.st.inventory()
        self.assertEqual(inv["notes"]["ACC-SW1"]["text"], "Rack 2.14\nTausch Q2")
        self.assertEqual(inv["seeds"], ["10.0.0.1"])
        with open(self.inv, encoding="utf-8") as f:
            self.assertIn("# my comment", f.read())                                # comments stay
        self.assertNotIn("devices", inv)                                           # not an endpoint 'keep' entry
        self.assertEqual(device_notes(inv)["acc-sw1"]["text"], "Rack 2.14\nTausch Q2")
        _set_device_note(self.st, "acc-sw1", "changed")                            # same device, other case
        self.assertEqual(list(self.st.inventory()["notes"]), ["ACC-SW1"])
        _set_device_note(self.st, "ACC-SW1", "")
        self.assertNotIn("notes", self.st.inventory())

    def test_limits(self):
        with self.assertRaises(ValueError):
            _set_device_note(self.st, "", "x")
        with self.assertRaises(ValueError):
            _set_device_note(self.st, "SW", "x" * 1001)

    def test_read_forms(self):
        n = device_notes({"notes": {"SW1": "plain text", "SW2": {"text": "", "at": None}, "SW3": {"text": "t", "at": "2026-12-11T10:00"}}})
        self.assertEqual(n, {"sw1": {"text": "plain text", "at": None}, "sw3": {"text": "t", "at": "2026-12-11T10:00"}})
        self.assertEqual(device_notes({"notes": ["bad"]}), {})

    def test_inventory_export_column(self):
        full = {"notes": {"acc-sw1": {"text": "Rack 2.14"}},
                "analysis": {"inventory": {"rows": [{"id": "ACC-SW1", "host": "ACC-SW1", "ports_used": 1, "ports_total": 2},
                                                    {"id": "ACC-SW2", "host": "ACC-SW2"}]}}}
        head, rows = _inventory_table(full)
        self.assertEqual(head[-1], "Note")
        self.assertEqual([r[-1] for r in rows], ["Rack 2.14", ""])


class TestOutage(unittest.TestCase):
    """Command bar "fail <device>": what each device takes with it when it fails (analysis.redundancy.fail)."""
    run_net = TestRing.run_net

    def test_gateway_switch_takes_everything(self):
        r, _ = self.run_net()
        self.assertEqual(r["fail"]["SW1"], sorted(["SW2", "SW3", "SW4", "SW5", "SW6", "SW11", "SW12", "SW13"]))

    def test_stub_and_ring(self):
        r, _ = self.run_net()
        self.assertEqual(r["fail"]["SW12"], ["SW11"])
        self.assertEqual(r["fail"]["SW2"], ["SW13"])      # the ring goes on the other way round
        self.assertNotIn("SW3", r["fail"])                # nothing hangs on SW3 alone
        self.assertNotIn("SW11", r["fail"])

    def test_no_core_no_map(self):
        r = views.analyze_redundancy({"nodes": [{"id": "A", "managed": True}], "links": []}, {"A": "sw"}, {"A": 3})
        self.assertEqual(r["fail"], {})


if __name__ == "__main__":
    unittest.main()
