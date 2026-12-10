"""Delete all data (scan dialog): current map and logs always; archives, host keys and network settings if chosen."""
import os
import shutil
import tempfile
import unittest

import yaml

from switchtopo.store import Store


INV = """# my comment
seeds: [10.0.0.1]
scope: 10.0.0.0/8
credentials:
  - name: default
    username: netadmin
skip_hosts: ["*aruba*"]
devices:
  - hostname: SW1
    tier: core
workers: 12
errors:
  crc_ppm_crit: 20
"""


class Wipe(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.data = os.path.join(self.d, "data")
        os.makedirs(os.path.join(self.data, "logs", "sessions"))
        os.makedirs(os.path.join(self.data, "raw"))
        os.makedirs(os.path.join(self.data, "archive", "2026-01-01_a"))
        for f in ("topology.json", "devices.json.gz", "layout.json", "yant.log", "yant.log.1", "known_hosts",
                  "oui_custom.csv", "logs/sessions/10.0.0.1.log", "raw/x.txt", "archive/2026-01-01_a/archive.json"):
            with open(os.path.join(self.data, f), "w") as fh:
                fh.write("{}")
        self.inv = os.path.join(self.d, "inventory.yaml")
        with open(self.inv, "w", encoding="utf-8") as fh:
            fh.write(INV)
        self.s = Store(self.data, self.inv)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def text(self):
        with open(self.inv, encoding="utf-8") as fh:
            return fh.read()

    def left(self):
        return sorted(n for n in os.listdir(self.data) if not n.startswith(".tmp-"))

    def test_map_and_logs_only(self):
        r = self.s.wipe()
        self.assertEqual(self.left(), ["archive", "known_hosts", "oui_custom.csv"])
        self.assertIn("yant.log", r["deleted"])
        self.assertEqual(r["settings"], [])
        self.assertIn("seeds", yaml.safe_load(self.text()))

    def test_everything(self):
        r = self.s.wipe(archives=True, host_keys=True, settings=True)
        self.assertEqual(self.left(), ["oui_custom.csv"])
        inv = yaml.safe_load(self.text())
        self.assertEqual(inv, {"workers": 12, "errors": {"crc_ppm_crit": 20}})       # general settings stay
        self.assertIn("# my comment", self.text())
        self.assertEqual(set(r["settings"]), {"seeds", "scope", "credentials", "skip_hosts", "devices"})

    def test_nothing_left(self):
        self.s.wipe(archives=True, host_keys=True, settings=True)
        with self.assertRaises(ValueError):
            self.s.wipe(archives=True, host_keys=True, settings=True)


if __name__ == "__main__":
    unittest.main()
