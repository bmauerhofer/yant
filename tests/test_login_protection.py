"""Scan dialog 'Scope and limits > Login protection': strict / normal / off -> stop limits for rejected logins."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.discovery import Discovery  # noqa: E402
from switchtopo.server import _login_protection, _scan_params  # noqa: E402


class Store:
    def __init__(self, **inv):
        self.inv = dict({"seeds": ["10.0.0.1"]}, **inv)

    def inventory(self):
        return self.inv


BASE = {"seeds": "10.0.0.1", "username": "u", "password": "p"}


def disc(**inv):
    return Discovery(dict({"credentials": [{"username": "admin"}]}, **inv), progress=lambda m: None)


class TestLoginProtection(unittest.TestCase):
    def test_levels(self):
        d = disc(login_protection="strict")
        self.assertEqual((d.auth_limit, d.auth_limit_known), (3, 3))
        d._login_result("10.0.0.1")                            # a login worked: strict still stops after 3
        for _ in range(3):
            d._login_result("10.0.0.2", "auth")
        self.assertIn("3 logins in a row", d.aborted)
        self.assertEqual((disc(login_protection="normal").auth_limit, disc(login_protection="normal").auth_limit_known), (3, 15))
        d = disc(login_protection="off")
        for _ in range(50):
            d._login_result("10.0.0.2", "auth")
        self.assertIsNone(d.aborted)

    def test_level_keeps_own_numbers(self):
        d = disc(login_protection="strict", auth_fail_limit=5)
        self.assertEqual((d.auth_limit, d.auth_limit_known), (5, 5))
        d = disc(login_protection="normal", auth_fail_limit=0, auth_fail_limit_known=20)
        self.assertEqual((d.auth_limit, d.auth_limit_known), (3, 20))

    def test_dialog(self):
        inv, _ = _scan_params(Store(), dict(BASE, login_protection="Strict"), None)
        self.assertEqual(inv["login_protection"], "strict")
        inv, _ = _scan_params(Store(login_protection="off"), dict(BASE), None)        # not sent: kept
        self.assertEqual(inv["login_protection"], "off")
        with self.assertRaises(ValueError):
            _scan_params(Store(), dict(BASE, login_protection="max"), None)

    def test_shown_level(self):
        self.assertEqual(_login_protection({}), "normal")
        self.assertEqual(_login_protection({"login_protection": "strict"}), "strict")
        self.assertEqual(_login_protection({"auth_fail_limit": 0, "auth_fail_limit_known": 0}), "off")
        self.assertEqual(_login_protection({"auth_fail_limit": 3, "auth_fail_limit_known": 3}), "strict")


if __name__ == "__main__":
    unittest.main()
