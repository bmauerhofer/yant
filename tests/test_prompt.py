"""Wrong prompt after login ('^@' – a NUL byte from the device): commands must still work."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo.collector import SSHSession, GENERIC_PROMPT, prompt_pattern  # noqa: E402


class FakeConn:
    """Netmiko stand-in: fails like Netmiko when it waits for a prompt that never comes."""

    def __init__(self, base, redetect):
        self.base_prompt = base
        self.redetect = redetect
        self.calls = []

    def clear_buffer(self):
        pass

    def set_base_prompt(self):
        self.base_prompt = self.redetect
        return self.redetect

    def send_command(self, cmd, read_timeout=None, expect_string=None):
        self.calls.append((cmd, expect_string))
        if expect_string is None and self.base_prompt == "^@":
            raise OSError("Pattern not detected: '\\\\^@' in output.")
        return f"output of {cmd}"


def session(conn):
    s = SSHSession("10.0.0.1", "u", "p")
    s.conn = conn
    return s


class TestPrompt(unittest.TestCase):
    def test_redetected_at_login(self):
        s = session(FakeConn("^@", "SW-ACC01"))
        s._check_prompt()
        self.assertIsNone(s.expect)
        self.assertEqual(s.run("show clock"), "output of show clock")

    def test_generic_prompt_when_still_wrong(self):
        s = session(FakeConn("^@", "^@"))
        s._check_prompt()
        self.assertEqual(s.expect, GENERIC_PROMPT)
        self.assertEqual(s.run("show ip arp 10.0.0.1"), "output of show ip arp 10.0.0.1")
        self.assertFalse(s.broken)

    def test_retry_during_scan(self):
        # prompt fine at login, '^@' later: the command waits for the login prompt, not for a prompt read now
        c = FakeConn("SW1", "^@")
        s = session(c)
        s._check_prompt()
        c.base_prompt = "^@"
        self.assertEqual(s.run("show mac address-table address 0000.0c9f.f014"), "output of show mac address-table address 0000.0c9f.f014")
        self.assertFalse(s.broken)
        self.assertEqual(c.calls, [("show mac address-table address 0000.0c9f.f014", prompt_pattern("SW1"))])

    def test_normal_prompt_fixed_pattern(self):
        c = FakeConn("CORE-SW1", "CORE-SW1")
        s = session(c)
        s._check_prompt()
        s.run("show version")
        self.assertEqual(c.calls, [("show version", prompt_pattern("CORE-SW1"))])    # no find_prompt per command


if __name__ == "__main__":
    unittest.main()
