"""Kept-open sessions: the alive check must not send a NUL byte (the switch echoes it as '^@', which Netmiko then
took for the prompt -> "Pattern not detected: '\\^@'" after 90 s); every command waits for the login prompt as
its own line, so the host name inside the output does not end the read early."""
import os
import re
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.collector import GENERIC_PROMPT, SSHSession, prompt_pattern  # noqa: E402


class Transport:
    active = True

    def is_active(self):
        return self.active


class Channel:
    def __init__(self):
        self.transport = Transport()
        self.closed = False
        self.exited = False

    def exit_status_ready(self):
        return self.exited


class IOS:
    """Like an IOS-XE core: a NUL byte is echoed as '^@'; find_prompt() then returns '^@'."""

    def __init__(self, kw, base="RZ2CORE01", host=None):
        self.base_prompt = base
        self.host = host or base                 # Netmiko cuts the IOS base prompt to 16 characters
        self.remote_conn = Channel()
        self.pending = ""
        self.calls = []

    def is_alive(self):                      # Netmiko: writes chr(0) to the channel
        self.pending = "^@"
        return True

    def find_prompt(self):
        p, self.pending = (self.pending or self.host + "#"), ""
        return p

    def send_command(self, cmd, read_timeout=None, expect_string=None):
        self.calls.append(expect_string)
        out = f"{self.host} uptime is 5 weeks\n\x00output of {cmd}\n{self.host}#"
        pattern = expect_string or re.escape(self.find_prompt())
        m = re.search(pattern, out)
        if not m:
            raise TimeoutError(f"Pattern not detected: {pattern!r} in output.")
        return out[:m.start()].rstrip("\n")

    def clear_buffer(self):
        pass

    def set_base_prompt(self):
        return self.base_prompt

    def disconnect(self):
        pass

    def enable(self):
        pass


class TestPrompt(unittest.TestCase):
    def setUp(self):
        mod = types.ModuleType("netmiko")
        mod.ConnectHandler = lambda **kw: IOS(kw)
        self._old = sys.modules.get("netmiko")
        sys.modules["netmiko"] = mod

    def tearDown(self):
        if self._old is None:
            sys.modules.pop("netmiko", None)
        else:
            sys.modules["netmiko"] = self._old

    def test_alive_sends_nothing(self):
        with SSHSession("10.0.0.1", "u", "p") as s:
            self.assertTrue(s.alive())
            self.assertEqual(s.conn.pending, "")           # no NUL byte written -> no '^@' echo
            out = s.run("show ip arp 10.30.200.49")
            self.assertIn("output of show ip arp", out)
            self.assertNotIn("\x00", out)
            self.assertFalse(s.broken)
            s.conn.remote_conn.exited = True              # exec-timeout: the switch closed the session
            self.assertFalse(s.alive())

    def test_stray_nul_echo_does_not_break_the_command(self):
        with SSHSession("10.0.0.1", "u", "p") as s:
            s.conn.pending = "^@"                         # whatever left it there (old alive check, keepalive)
            out = s.run("show mac address-table address 7c21.0ea2.fabf")
            self.assertIn("output of show mac", out)
            self.assertFalse(s.broken)
            self.assertEqual(s.conn.calls, [prompt_pattern("RZ2CORE01")])

    def test_host_name_in_output_does_not_end_the_read(self):
        with SSHSession("10.0.0.1", "u", "p") as s:
            out = s.run("show version")
        self.assertTrue(out.startswith("RZ2CORE01 uptime is"))
        self.assertIn("output of show version", out)      # not cut off after 'RZ2CORE01'

    def test_pattern(self):
        rx = re.compile(prompt_pattern("RZ2CORE01"))
        self.assertTrue(rx.search("bla\nRZ2CORE01#"))
        self.assertTrue(rx.search("bla\nRZ2CORE01>"))
        self.assertTrue(rx.search("bla\nRZ2CORE01# "))
        self.assertFalse(rx.search("RZ2CORE01 uptime is 5 weeks"))
        self.assertFalse(rx.search("Device ID: RZ2CORE01#x"))
        self.assertFalse(rx.search("XRZ2CORE01#"))
        rx = re.compile(prompt_pattern("PRESW-W1-B-ACCES"))                 # cut to 16 characters by Netmiko
        self.assertTrue(rx.search("x\nPRESW-W1-B-ACCESS01#"))
        self.assertTrue(rx.search("x\nPRESW-W1-B-ACCES#"))
        self.assertFalse(rx.search("PRESW-W1-B-ACCESS01 uptime is 2 days"))
        self.assertTrue(re.search(prompt_pattern("sw-1.a/b"), "x\nsw-1.a/b#"))   # escaped

    def test_long_host_name(self):
        sys.modules["netmiko"].ConnectHandler = lambda **kw: IOS(kw, base="PRESW-W1-B-ACCES", host="PRESW-W1-B-ACCESS01")
        with SSHSession("10.83.48.3", "u", "p") as s:
            out = s.run("show version")
            self.assertFalse(s.broken)
        self.assertTrue(out.startswith("PRESW-W1-B-ACCESS01 uptime is"))
        self.assertIn("output of show version", out)

    def test_unusual_prompt_falls_back(self):
        sys.modules["netmiko"].ConnectHandler = lambda **kw: IOS(kw, base="^@")
        with SSHSession("10.0.0.1", "u", "p") as s:
            self.assertEqual(s.expect, GENERIC_PROMPT)
            self.assertIsNone(s.prompt_rx)


if __name__ == "__main__":
    unittest.main()
