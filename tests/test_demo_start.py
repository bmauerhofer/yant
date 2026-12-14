"""The demo must start from a fresh download: demo/inventory.yaml is not in the repository."""
import os
import shutil
import sys
import tempfile
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo.__main__ import demo_inventory  # noqa: E402

TEMPLATE = os.path.join(ROOT, "demo", "inventory.demo.yaml")


class TestDemoStart(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        shutil.copy(TEMPLATE, self.d)
        self.path = os.path.join(self.d, "inventory.yaml")

    def read(self, path=None):
        with open(path or self.path, encoding="utf-8") as f:
            return yaml.safe_load(f)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(text)

    def test_created_from_template(self):
        self.assertEqual(demo_inventory(self.d), self.path)
        self.assertEqual(self.read(), self.read(TEMPLATE))
        self.assertTrue(self.read()["seeds"])

    def test_own_settings_stay(self):
        text = "# mine\nseeds:\n- 10.0.0.3\nworkers: 2\n"
        self.write(text)
        demo_inventory(self.d)
        with open(self.path, encoding="utf-8") as f:
            self.assertEqual(f.read(), text)

    def test_wiped_settings_are_filled_in(self):
        self.write("update_check: false\nworkers: 2\nseeds: []\n")
        demo_inventory(self.d)
        inv = self.read()
        self.assertEqual(inv["seeds"], ["10.0.0.2"])
        self.assertEqual(inv["workers"], 2)                     # own value wins
        self.assertIs(inv["update_check"], False)


if __name__ == "__main__":
    unittest.main()
