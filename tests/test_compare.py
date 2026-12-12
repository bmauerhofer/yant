"""Compare mode: an archived network map is read for comparison without changing the archive."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from switchtopo.store import Store  # noqa: E402


def digest(folder):
    h = {}
    for base, _, files in os.walk(folder):
        for f in files:
            p = os.path.join(base, f)
            with open(p, "rb") as x:
                h[os.path.relpath(p, folder)] = hashlib.sha1(x.read()).hexdigest()
    return h


class TestCompare(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        cls.topo = demo_topo()[0]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.st = Store(os.path.join(self.tmp, "data"), os.path.join(self.tmp, "inv.yaml"))
        with open(self.st.topo_path, "w", encoding="utf-8") as f:
            json.dump(self.topo, f)
        self.aid = self.st.archive("Before")["id"]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_read_only(self):
        folder = os.path.join(self.st.archive_dir, self.aid)
        before = digest(folder)
        full = self.st.archive_full(self.aid)
        self.assertEqual(full["archive"]["name"], "Before")
        self.assertEqual(full["archive"]["id"], self.aid)
        self.assertIn("analysis", full)
        self.assertIn("redundancy", full["analysis"])
        self.assertTrue(full["positions"])                       # laid out although the archive had no layout
        self.assertEqual(digest(folder), before)                 # the archive itself is unchanged (no layout saved)
        self.assertEqual(sorted(os.listdir(self.st.data_dir)), ["archive"])   # no temp copy in the data folder

    def test_bad_ids(self):
        for aid in (None, "", "..", "../x", ".hidden", "nope", "a/b"):
            with self.assertRaises(ValueError, msg=aid):
                self.st.archive_full(aid)


if __name__ == "__main__":
    unittest.main()
