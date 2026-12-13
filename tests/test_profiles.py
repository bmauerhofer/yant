"""Scan profiles: the settings of the scan dialog under a name, never with a password."""
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import profiles  # noqa: E402
from switchtopo.server import _change_profile, _profile_used  # noqa: E402
from switchtopo.store import Store  # noqa: E402

FORM = {"scan_mode": "cdp", "seeds": "10.20.0.1, sw2", "scope": ["10.20.0.0/16", "!10.20.99.0/24"], "max_hops": "3",
        "username": "netops", "password": "geheim1", "enable": "geheim2", "jump_host": "jump:2222", "jump_user": "me",
        "jump_password": "geheim3", "workers": 16, "login_protection": "strict", "read_routing": True, "foo": "bar"}


class TestProfiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.yaml")
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("# mine\nseeds:\n  - 10.0.0.1\n")
        self.st = Store(os.path.join(self.tmp, "data"), self.path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def do(self, action, name, **k):
        return _change_profile(self.st, dict(k, action=action, name=name))

    def test_no_password_is_stored(self):
        r = self.do("create", "Kehl", settings=FORM)
        with open(self.path, encoding="utf-8") as f:
            text = f.read()
        for x in ("geheim", "password", "foo"):
            self.assertNotIn(x, text)
        self.assertIn("# mine", text)
        s = r["profiles"][0]["settings"]
        self.assertEqual((s["seeds"], s["max_hops"], s["workers"], s["jump_host"]), (["10.20.0.1", "sw2"], "3", 16, "jump:2222"))
        self.assertEqual(self.st.inventory()["seeds"], ["10.0.0.1"])         # the current settings stay

    def test_life_cycle(self):
        self.do("create", "Kehl", settings=FORM)
        with self.assertRaises(ValueError):
            self.do("create", " kehl ", settings=FORM)
        self.do("create", "2024", settings={"scan_mode": "ips", "targets": "10.1.1.1-9"})      # YAML could read a number
        _profile_used(self.st, "kehl")
        self.assertEqual(self.st.inventory()["scan_profile"], "Kehl")
        self.do("update", "Kehl", settings=dict(FORM, seeds="10.20.0.2"))
        p = {x["name"]: x for x in profiles.listing(self.st.inventory())}
        self.assertEqual(list(p), ["2024", "Kehl"])
        self.assertTrue(p["Kehl"]["used"])                                    # saving keeps the date of the last scan
        self.assertEqual(p["Kehl"]["settings"]["seeds"], ["10.20.0.2"])
        with self.assertRaises(ValueError):
            self.do("rename", "Kehl", new_name="2024")
        self.assertEqual(self.do("rename", "Kehl", new_name="Werk Kehl")["scan_profile"], "Werk Kehl")
        _profile_used(self.st, "")
        self.assertNotIn("scan_profile", self.st.inventory())
        self.do("delete", "Werk Kehl")
        self.do("delete", "2024")
        self.assertNotIn("scan_profiles", self.st.inventory())
        for bad in ("", "x" * 61):
            with self.assertRaises(ValueError):
                self.do("create", bad, settings=FORM)

    def test_hand_written_and_wipe(self):
        self.assertEqual(profiles.listing({"scan_profiles": ["bad"]}), [])
        p = profiles.listing({"scan_profiles": {"A": {"workers": "x", "seeds": "a"}, "B": 3}})
        self.assertEqual([(x["name"], x["settings"]["workers"]) for x in p], [("A", 8)])
        self.assertIn("scan_profiles", Store.NETWORK_KEYS)


if __name__ == "__main__":
    unittest.main()
