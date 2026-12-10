"""Catalyst 2960/C1000 FlexStack has one Active (Master), the rest Member – no Standby: not a finding there."""
import unittest

from switchtopo.analysis import analyze_stacks


def topo(model):
    mem = [{"num": 1, "role": "Active", "state": "Ready", "model": model},
           {"num": 2, "role": "Member", "state": "Ready", "model": model},
           {"num": 3, "role": "Member", "state": "Ready", "model": model}]
    return {"nodes": [{"id": "SW", "managed": True, "platform": model, "stack": {"type": "stack", "members": mem}}],
            "links": []}


def no_standby(model):
    return any("No Standby" in w["text"] for w in analyze_stacks(topo(model))["SW"]["warnings"])


class FlexStack(unittest.TestCase):
    def test_2960_no_warning(self):
        for m in ("WS-C2960X-48FPD-L", "WS-C2960S-24PS-L", "WS-C2960XR-24TS-I", "C1000-48P-4G-L"):
            self.assertFalse(no_standby(m), m)

    def test_stackwise_still_warns(self):
        self.assertTrue(no_standby("C9300-48P"))
        self.assertTrue(no_standby("WS-C3850-48P"))


if __name__ == "__main__":
    unittest.main()
