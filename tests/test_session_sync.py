"""A command that times out (CLI waits for more input) must not spoil the following outputs: new login."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.collector import SSHSession  # noqa: E402

LOGINS = []


class StuckCLI:
    """Like the IOS-XE case: after '[' in a filter the CLI waits for ']' and answers everything with its prompt."""

    def __init__(self, kw):
        LOGINS.append(kw["host"])
        self.stuck = False

    def send_command(self, cmd, read_timeout=None):
        if self.stuck:
            return 'Until "]">'
        if "[" in cmd:
            self.stuck = True
            raise TimeoutError("Pattern not detected: 'SW\\#' in output.")
        return f"output of {cmd}"

    def is_alive(self):
        return True

    def disconnect(self):
        pass

    def enable(self):
        pass


class TestResync(unittest.TestCase):
    def setUp(self):
        LOGINS.clear()
        mod = types.ModuleType("netmiko")
        mod.ConnectHandler = lambda **kw: StuckCLI(kw)
        self._old = sys.modules.get("netmiko")
        sys.modules["netmiko"] = mod

    def tearDown(self):
        if self._old is None:
            sys.modules.pop("netmiko", None)
        else:
            sys.modules["netmiko"] = self._old

    def test_new_login_after_timeout(self):
        with SSHSession("10.0.0.1", "u", "p") as s:
            self.assertEqual(s.run("show version"), "output of show version")
            self.assertTrue(s.run("show mac address-table | exclude [ ]Po").startswith("% Error"))
            self.assertFalse(s.alive())                       # a kept-open session is not reused like this
            self.assertEqual(s.run("show standby brief"), "output of show standby brief")
            self.assertEqual(s.run("show ip protocols"), "output of show ip protocols")
        self.assertEqual(LOGINS, ["10.0.0.1", "10.0.0.1"])
        self.assertEqual(s.reconnects, 1)


if __name__ == "__main__":
    unittest.main()
