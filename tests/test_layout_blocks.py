"""Block layout for large networks: access switches under their distribution pair, long rows wrapped."""
import unittest

from switchtopo import layout as L


def big(pairs=8, acc=14):
    N, Lk = [], []

    def n(i, t="switch", m=True):
        N.append({"id": i, "type": t, "managed": m, "hostname": i})

    def l(a, b):
        Lk.append({"a": a, "b": b})
    n("CORE-01"); n("CORE-02"); l("CORE-01", "CORE-02")
    for d in range(pairs):
        da, db = f"DIST-{d}A", f"DIST-{d}B"
        n(da); n(db); l(da, db)
        for c in ("CORE-01", "CORE-02"):
            l(c, da); l(c, db)
        for a in range(acc):
            A = f"ACC-{d}-{a:02}"; n(A); l(da, A); l(db, A)
            n(f"AP-{d}-{a}", "ap", False); l(A, f"AP-{d}-{a}")
        n(f"ACC-{d}-CH"); l(f"ACC-{d}-{acc - 1:02}", f"ACC-{d}-CH")    # daisy chain below the last one
    return {"nodes": N, "links": Lk}


class Blocks(unittest.TestCase):
    def test_access_under_its_distribution_pair(self):
        T = big()
        pos = L.auto_layout(T, {"x": 1})
        cx = lambda i: pos[i]["x"] + L.NODE_W / 2      # noqa: E731
        for d in range(8):
            mine = [k for k in pos if k.startswith(f"ACC-{d}-")]
            lo, hi = min(cx(k) for k in mine), max(cx(k) for k in mine)
            # both distribution switches above their own access switches, no foreign access switch in between
            for dd in (f"DIST-{d}A", f"DIST-{d}B"):
                self.assertTrue(lo - 1 <= cx(dd) <= hi + 1, dd)
            other = [k for k in pos if k.startswith("ACC-") and not k.startswith(f"ACC-{d}-")
                     and pos[k]["y"] == pos[mine[0]]["y"]]
            self.assertFalse([k for k in other if lo < cx(k) < hi], d)

    def test_wrapped_and_compact(self):
        T = big()
        pos = L.auto_layout(T, {"x": 1})
        acc_y = {pos[k]["y"] for k in pos if k.startswith("ACC-") and not k.endswith("CH")}
        self.assertEqual(len(acc_y), 3)                 # 14 access switches -> 3 rows of 5
        xs = [p["x"] for p in pos.values()]
        self.assertLess(max(xs) - min(xs), 8 * 6 * 220 + 8 * 200)   # not one endless row of 112 switches
        # the core stands over the middle of the network
        mid = (max(xs) + min(xs)) / 2
        self.assertLess(abs((pos["CORE-01"]["x"] + pos["CORE-02"]["x"]) / 2 - mid), 600)

    def test_chain_follows_its_switch(self):
        pos = L.auto_layout(big(2, 4), {"x": 1})
        self.assertLess(abs(pos["ACC-0-CH"]["x"] - pos["ACC-0-03"]["x"]), 700)

    def test_wrap_setting(self):          # 12 access switches + 1 in a chain
        pos = L.auto_layout(big(1, 12), {"layout_wrap": 13})
        self.assertEqual(len({pos[k]["y"] for k in pos if k.startswith("ACC-") and not k.endswith("CH")}), 1)


def with_dc():
    T = big(3, 6)
    N, Lk = T["nodes"], T["links"]
    for i in ("DC-SPINE-1", "DC-SPINE-2"):
        N.append({"id": i, "type": "switch", "managed": True, "hostname": i, "platform": "N9K-C9332C",
                  "vpc": {"enabled": True, "domain": 10}})
        Lk += [{"a": "CORE-01", "b": i}, {"a": "CORE-02", "b": i}]
    Lk.append({"a": "DC-SPINE-1", "b": "DC-SPINE-2"})
    for k in range(4):
        leaf = f"SRV-LEAF-{k}"
        N.append({"id": leaf, "type": "switch", "managed": True, "hostname": leaf, "platform": "N9K-C93180YC-FX3"})
        Lk += [{"a": "DC-SPINE-1", "b": leaf}, {"a": "DC-SPINE-2", "b": leaf}]
    return T


class DataCenter(unittest.TestCase):
    def test_core_and_access(self):
        T = with_dc()
        t = L.tiers(T, {"x": 1})
        self.assertEqual({t["DC-SPINE-1"], t["DC-SPINE-2"]}, {L.DC_TIER})
        self.assertEqual({t[f"SRV-LEAF-{k}"] for k in range(4)}, {L.DC_ACCESS})
        # a tier set by hand stays
        man = L.tiers(T, {"devices": [{"hostname": "SRV-LEAF-0", "tier": "datacenter"}]})
        self.assertEqual(man["SRV-LEAF-0"], L.DC_TIER)

    def test_data_center_left_of_the_campus(self):
        T = with_dc()
        pos = L.auto_layout(T, {"x": 1})
        y = lambda i: pos[i]["y"]      # noqa: E731
        self.assertTrue(y("DC-SPINE-1") < y("SRV-LEAF-0") < y("CORE-01") < y("DIST-0A"))
        dc = [pos[i]["x"] for i in pos if i.startswith(("DC-", "SRV-"))]
        lan = [pos[i]["x"] for i in pos if i.startswith(("DIST-", "ACC-"))]
        self.assertLess(max(dc), min(lan))
        # the campus core over the campus, not between campus and data center
        core = (pos["CORE-01"]["x"] + pos["CORE-02"]["x"]) / 2
        self.assertGreater(core, min(lan))


if __name__ == "__main__":
    unittest.main()
