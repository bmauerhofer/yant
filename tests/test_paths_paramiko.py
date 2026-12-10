"""Short file names for raw outputs (Windows without long path support), Paramiko 5 detection, 'algo' reason."""
import os
import tempfile
import unittest
from unittest import mock

from switchtopo import collector
from switchtopo.collector import (DemoSession, SSHSession, classify, cmd_file, paramiko_too_new, slug,
                                  slug_long)

LONG = ("show interfaces | include line protocol|address is|last clearing|duplex|input queue|minute input|"
        "minute output|packets input|packets output|runts|input errors|output errors|late collision|unknown protocol")


class Slug(unittest.TestCase):
    def test_short_commands_unchanged(self):
        self.assertEqual(slug("show version"), "show_version.txt")
        self.assertEqual(slug("show cdp neighbors detail"), slug_long("show cdp neighbors detail"))

    def test_long_commands_cut_with_hash(self):
        s = slug(LONG)
        self.assertLessEqual(len(s), 73)
        self.assertTrue(s.startswith("show_interfaces_include_line_protocol"))
        self.assertNotEqual(s, slug(LONG + "|crc"))              # unique per command
        self.assertEqual(s, slug(LONG))                          # stable

    def test_old_long_name_is_still_read(self):
        with tempfile.TemporaryDirectory() as root:
            d = os.path.join(root, "devices", "x")
            os.makedirs(d)
            with open(os.path.join(d, slug_long(LONG)), "w", encoding="utf-8") as f:
                f.write("old")
            self.assertEqual(cmd_file(d, LONG), os.path.join(d, slug_long(LONG)))
            self.assertEqual(DemoSession("x", root).run(LONG), "old")
            with open(os.path.join(d, slug(LONG)), "w", encoding="utf-8") as f:
                f.write("new")
            self.assertEqual(DemoSession("x", root).run(LONG), "new")      # the short name wins

    def test_raw_write_failure_does_not_stop_the_poll(self):
        s = SSHSession("10.0.0.1", "u", "p", raw_dir=os.path.join(tempfile.gettempdir(), "yant-test-raw"))
        s.conn = mock.Mock()
        s.conn.send_command.return_value = "Cisco IOS Software"
        s.conn.base_prompt = "SW1"
        with mock.patch("builtins.open", side_effect=OSError("path too long")), mock.patch("os.makedirs"):
            self.assertEqual(s.run("show version"), "Cisco IOS Software")


class Paramiko(unittest.TestCase):
    def test_version_check(self):
        self.assertTrue(paramiko_too_new("5.1.0"))
        self.assertTrue(paramiko_too_new("6.0"))
        self.assertFalse(paramiko_too_new("4.0.0"))
        self.assertFalse(paramiko_too_new("3.5.0"))
        self.assertFalse(paramiko_too_new(""))
        self.assertFalse(paramiko_too_new("dev"))

    def test_no_common_algorithm(self):
        self.assertEqual(classify(Exception("Incompatible ssh peer (no acceptable kex algorithm)")), "algo")
        self.assertEqual(classify(Exception("no matching key exchange algorithm found")), "algo")
        self.assertIn("paramiko<5", collector.ACCESS["algo"][1])


if __name__ == "__main__":
    unittest.main()
