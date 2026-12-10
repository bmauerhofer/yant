"""Archive dialog: export an archive as a .yant file and import it again (also on another PC)."""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.store import Store  # noqa: E402


class TestArchiveTransfer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.src = Store(os.path.join(self.tmp, "a"), os.path.join(self.tmp, "a.yaml"))
        d = self.src.data_dir
        with open(os.path.join(d, "topology.json"), "w", encoding="utf-8") as f:
            json.dump({"generated": "2026-11-20T10:00:00", "nodes": [{"id": "SW1", "managed": True}]}, f)
        os.makedirs(os.path.join(d, "raw", "10.0.0.1"))
        with open(os.path.join(d, "raw", "10.0.0.1", "version.txt"), "w") as f:
            f.write("Cisco IOS XE")
        self.aid = self.src.archive("Graz · site")["id"]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def export(self, store=None, aid=None):
        buf = io.BytesIO()
        name, meta = (store or self.src).export_archive(aid or self.aid, buf)
        path = os.path.join(self.tmp, "x.yant")
        with open(path, "wb") as f:
            f.write(buf.getvalue())
        return name, path

    def test_roundtrip_on_another_pc(self):
        name, path = self.export()
        self.assertEqual(name, "YANT Graz · site.yant")
        other = Store(os.path.join(self.tmp, "b"), os.path.join(self.tmp, "b.yaml"))
        meta = other.import_archive(path)
        self.assertEqual(meta["name"], "Graz · site")
        self.assertEqual(meta["switches"], 1)
        self.assertIn("imported_at", meta)
        self.assertEqual([a["name"] for a in other.archives()], ["Graz · site"])
        other.restore(meta["id"])
        with open(os.path.join(other.data_dir, "raw", "10.0.0.1", "version.txt")) as f:
            self.assertEqual(f.read(), "Cisco IOS XE")
        self.assertFalse(os.path.exists(os.path.join(other.data_dir, "yant-archive.json")))

    def test_same_name_gets_a_number(self):
        _, path = self.export()
        self.assertEqual(self.src.import_archive(path)["name"], "Graz · site (2)")
        self.assertEqual(self.src.import_archive(path)["name"], "Graz · site (3)")
        self.assertEqual(len(self.src.archives()), 3)

    def test_bad_files(self):
        p = os.path.join(self.tmp, "bad.yant")
        with open(p, "wb") as f:
            f.write(b"not a zip")
        with self.assertRaises(ValueError):
            self.src.import_archive(p)
        with zipfile.ZipFile(p, "w") as z:              # a ZIP without archive.json
            z.writestr("topology.json", "{}")
        with self.assertRaises(ValueError):
            self.src.import_archive(p)
        with zipfile.ZipFile(p, "w") as z:              # path outside the archive folder
            z.writestr("archive.json", json.dumps({"name": "x"}))
            z.writestr("../../evil.txt", "x")
        with self.assertRaises(ValueError):
            self.src.import_archive(p)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "evil.txt")))
        self.assertEqual(len(self.src.archives()), 1)   # nothing half imported

    def test_unknown_archive(self):
        with self.assertRaises(ValueError):
            self.src.export_archive("../a", io.BytesIO())
        with self.assertRaises(ValueError):
            self.src.export_archive("nope", io.BytesIO())


if __name__ == "__main__":
    unittest.main()
