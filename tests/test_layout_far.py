"""No device far away from its neighbours (many APs used to widen the rows; new devices in a kept plan)."""
import unittest

from switchtopo import layout as L


def topo(with_new=True):
    N, Lk = [], []

    def n(i, t="switch", m=True):
        N.append({"id": i, "type": t, "managed": m, "hostname": i})

    def l(a, b):
        Lk.append({"a": a, "b": b})
    n("CORE-01"); n("CORE-02"); l("CORE-01", "CORE-02")
    for d in range(1, 4):
        D = f"DIST-{d}"; n(D); l("CORE-01", D); l("CORE-02", D)
        for a in range(1, 7):
            A = f"ACC-{d}-{a}"; n(A); l(D, A)
            for p in range(5):
                ap = f"AP-{d}-{a}-{p}"; n(ap, "ap", False); l(A, ap)
    if with_new:
        n("VMHOST1", "unknown", False); l("ACC-3-6", "VMHOST1"); l("ACC-3-5", "VMHOST1")
    n("SRV-X", "server", False); l("DIST-1", "SRV-X"); l("DIST-2", "SRV-X")
    return {"nodes": N, "links": Lk}


class FarAway(unittest.TestCase):
    def test_near_neighbours(self):
        pos = L.auto_layout(topo())
        mid = (pos["ACC-3-6"]["x"] + pos["ACC-3-5"]["x"]) / 2
        self.assertLess(abs(pos["VMHOST1"]["x"] - mid), 400)
        mid = (pos["DIST-1"]["x"] + pos["DIST-2"]["x"]) / 2
        self.assertLess(abs(pos["SRV-X"]["x"] - mid), 400)
        xs = [p["x"] for p in pos.values()]
        acc = [pos[k]["x"] for k in pos if k.startswith("ACC")]
        self.assertLess(max(xs) - max(acc), 400)          # nothing far right of the network

    def test_new_device_in_kept_plan(self):
        old = L.auto_layout(topo(False))
        keep = {k: {"x": v["x"] + 3000, "y": v["y"] + 200} for k, v in old.items()}
        pos = L.auto_layout(topo(), keep=keep)
        for k, v in keep.items():
            self.assertEqual(pos[k], v)
        nb = keep["ACC-3-6"]
        self.assertLess(abs(pos["VMHOST1"]["x"] - nb["x"]), 500)
        self.assertLess(abs(pos["VMHOST1"]["y"] - nb["y"]), 400)


if __name__ == "__main__":
    unittest.main()
