"""Scan dialog 'Scope and limits > Scan speed': parallel SSH sessions (inventory.yaml 'workers'), 1–32 in the GUI; a higher
value from inventory.yaml is kept as it is."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.discovery import Discovery  # noqa: E402
from switchtopo.server import WORKERS_MAX, _scan_params  # noqa: E402


class Store:
    def __init__(self, **inv):
        self.inv = dict({"seeds": ["10.0.0.1"]}, **inv)

    def inventory(self):
        return self.inv


BASE = {"seeds": "10.0.0.1", "username": "u", "password": "p"}


class TestWorkers(unittest.TestCase):
    def test_from_dialog(self):
        inv, _ = _scan_params(Store(workers=8), dict(BASE, workers=16), None)
        self.assertEqual(inv["workers"], 16)
        self.assertEqual(Discovery(inv, {"default": "p"}).workers, 16)
        inv, _ = _scan_params(Store(workers=8), dict(BASE, workers="4"), None)
        self.assertEqual(inv["workers"], 4)

    def test_not_sent_keeps_inventory(self):
        inv, _ = _scan_params(Store(workers=12), dict(BASE), None)
        self.assertEqual(inv["workers"], 12)

    def test_limits(self):
        for bad in (0, -1, "x", WORKERS_MAX + 1, 100):
            with self.assertRaises(ValueError):
                _scan_params(Store(workers=8), dict(BASE, workers=bad), None)
        inv, _ = _scan_params(Store(workers=8), dict(BASE, workers=WORKERS_MAX), None)
        self.assertEqual(inv["workers"], WORKERS_MAX)

    def test_jumphost_key_file_is_kept(self):
        """The dialog has no key-file field any more: a key_file from inventory.yaml survives a scan from the GUI."""
        st = Store(jumphost={"host": "jump", "username": "j", "key_file": "~/.ssh/id_ed25519"})
        inv, _ = _scan_params(st, dict(BASE, jump_host="jump", jump_user="j"), None)
        self.assertEqual(inv["jumphost"]["key_file"], "~/.ssh/id_ed25519")
        inv, _ = _scan_params(st, dict(BASE, jump_host="jump", jump_user="j", jump_key=""), None)   # explicitly cleared
        self.assertNotIn("key_file", inv["jumphost"])

    def test_higher_yaml_value_stays(self):
        inv, _ = _scan_params(Store(workers=48), dict(BASE, workers=48), None)     # unchanged in the dialog
        self.assertEqual(inv["workers"], 48)
        with self.assertRaises(ValueError):
            _scan_params(Store(workers=48), dict(BASE, workers=40), None)


if __name__ == "__main__":
    unittest.main()
