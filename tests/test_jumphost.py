"""Jumphost: host key check, trust, channels through the jumphost, error classification.

Paramiko and Netmiko are replaced by small fakes, so that the test runs without network and without the packages.
"""
import os
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.collector import Jumphost, SessionError, SSHSession, host_key_fingerprint  # noqa: E402
from switchtopo.discovery import Discovery  # noqa: E402


class FakeKey:
    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return b"jumphost-key"

    def get_base64(self):
        return "AAAAC3NzaC1lZDI1NTE5AAAAIFake"


class World:
    """Behaviour of the fake jumphost."""
    def __init__(self):
        self.reset()

    def reset(self):
        self.connects = []
        self.auth_fail = False
        self.changed_key = False
        self.channel = {}        # (host, port) -> "ok" | ChannelException(code) | "timeout"
        self.opened = []


W = World()


class AuthenticationException(Exception):
    pass


class BadHostKeyException(Exception):
    def __init__(self, hostname, got_key, expected_key):
        super().__init__(f"Host key for server {hostname} does not match")
        self.key = got_key


class ChannelException(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


class SSHException(Exception):
    pass


class HostKeys(dict):
    def add(self, hostname, keytype, key):
        self[hostname] = key

    def load(self, path):
        for line in open(path):
            if line.strip():
                self[line.split()[0]] = FakeKey()


class Channel:
    def __init__(self, dest):
        self.dest = dest
        self.closed = False

    def close(self):
        self.closed = True


class Transport:
    def is_active(self):
        return True

    def set_keepalive(self, n):
        self.keepalive = n

    def open_channel(self, kind, dest, src, timeout=None):
        assert kind == "direct-tcpip"
        W.opened.append(dest)
        b = W.channel.get(dest, "ok")
        if b == "timeout":
            raise SSHException("Timeout opening channel.")
        if isinstance(b, Exception):
            raise b
        return Channel(dest)


class MissingHostKeyPolicy:
    pass


class SSHClient:
    def __init__(self):
        self.hk = HostKeys()
        self.t = Transport()

    def load_system_host_keys(self):
        pass

    def get_host_keys(self):
        return self.hk

    def set_missing_host_key_policy(self, p):
        self.policy = p

    def connect(self, hostname, port=22, username=None, password=None, key_filename=None, allow_agent=True,
                look_for_keys=True, timeout=None, banner_timeout=None, auth_timeout=None):
        W.connects.append(dict(hostname=hostname, port=port, username=username, password=password,
                               key_filename=key_filename))
        name = hostname if port == 22 else f"[{hostname}]:{port}"
        if W.changed_key and name in self.hk:
            raise BadHostKeyException(name, FakeKey(), self.hk[name])
        if name not in self.hk:
            self.policy.missing_host_key(self, name, FakeKey())
        if W.auth_fail:
            raise AuthenticationException("Authentication failed.")

    def get_transport(self):
        return self.t

    def close(self):
        pass


fake_paramiko = types.ModuleType("paramiko")
for _n in ("SSHClient", "MissingHostKeyPolicy", "AuthenticationException", "BadHostKeyException", "ChannelException",
           "SSHException"):
    setattr(fake_paramiko, _n, globals()[_n])


class FakeConn:
    def __init__(self, params):
        self.params = params

    def enable(self):
        pass

    def find_prompt(self):
        return "SW1#"

    def send_command(self, cmd, read_timeout=None):
        return "SW1 uptime is 1 week\n"

    def disconnect(self):
        pass


NETMIKO_CALLS = []
fake_netmiko = types.ModuleType("netmiko")
fake_netmiko.ConnectHandler = lambda **kw: NETMIKO_CALLS.append(kw) or FakeConn(kw)
FP = host_key_fingerprint(FakeKey())


class Base(unittest.TestCase):
    def setUp(self):
        W.reset()
        NETMIKO_CALLS.clear()
        self._mods = {k: sys.modules.get(k) for k in ("paramiko", "netmiko")}
        sys.modules["paramiko"], sys.modules["netmiko"] = fake_paramiko, fake_netmiko
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        for k, v in self._mods.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    def jump(self, **kw):
        inv = {"jumphost": dict({"host": "jump.lab", "username": "ops"}, **kw.pop("cfg", {}))}
        return Jumphost.from_inventory(inv, kw.pop("pw", {"jumphost": "secret"}), self.dir)


class HostKey(Base):
    def test_unknown_key_rejected_with_fingerprint(self):
        j = self.jump()
        with self.assertRaises(SessionError) as c:
            j.connect()
        self.assertEqual(c.exception.reason, "hostkey")
        self.assertIn(FP, str(c.exception))
        self.assertEqual(j.fingerprint, FP)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "known_hosts")))

    def test_trust_stores_key_and_is_used_next_time(self):
        j = self.jump(pw={"jumphost": "secret", "jumphost:trust": FP})
        j.connect()
        kh = open(os.path.join(self.dir, "known_hosts")).read()
        self.assertTrue(kh.startswith("jump.lab ssh-ed25519 "))
        self.jump().connect()          # no trust needed any more: key comes from known_hosts
        self.assertEqual(W.connects[-1]["password"], "secret")

    def test_wrong_trust_is_not_accepted(self):
        j = self.jump(pw={"jumphost:trust": "SHA256:somethingelse"})
        with self.assertRaises(SessionError) as c:
            j.connect()
        self.assertEqual(c.exception.reason, "hostkey")

    def test_changed_key_is_refused(self):
        self.jump(pw={"jumphost:trust": FP}).connect()
        W.changed_key = True
        with self.assertRaises(SessionError) as c:
            self.jump().connect()
        self.assertIn("CHANGED", str(c.exception))

    def test_port_in_host(self):
        j = self.jump(cfg={"host": "jump.lab:2222"}, pw={"jumphost:trust": FP})
        j.connect()
        self.assertEqual(W.connects[-1]["port"], 2222)
        self.assertEqual(j.label(), "jump.lab:2222")
        self.assertIn("[jump.lab]:2222", open(os.path.join(self.dir, "known_hosts")).read())

    def test_key_file_and_agent_without_password(self):
        j = self.jump(cfg={"key_file": "~/.ssh/id_ed25519"}, pw={"jumphost:trust": FP})
        j.connect()
        self.assertIsNone(W.connects[-1]["password"])
        self.assertTrue(W.connects[-1]["key_filename"].endswith(".ssh/id_ed25519"))


class Channels(Base):
    def trusted(self):
        j = self.jump(pw={"jumphost": "secret", "jumphost:trust": FP})
        j.connect()
        return j

    def test_auth_failure_cached(self):
        W.auth_fail = True
        j = self.jump(pw={"jumphost:trust": FP})
        for _ in range(3):
            with self.assertRaises(SessionError) as c:
                j.open("10.0.0.2")
            self.assertEqual(c.exception.reason, "jump")
        self.assertEqual(len(W.connects), 1)       # not retried for every switch

    def test_open_errors(self):
        j = self.trusted()
        W.channel[("10.0.0.9", 22)] = ChannelException(1, "Administratively prohibited")
        W.channel[("10.0.0.8", 22)] = ChannelException(2, "Connect failed")
        W.channel[("10.0.0.7", 22)] = "timeout"
        for host, reason in (("10.0.0.9", "forwarding"), ("10.0.0.8", "refused"), ("10.0.0.7", "timeout")):
            with self.assertRaises(SessionError) as c:
                j.open(host)
            self.assertEqual(c.exception.reason, reason, host)
        self.assertEqual(j.probe("10.0.0.8"), "refused")
        self.assertIsNone(j.probe("10.0.0.2"))

    def test_ssh_session_uses_channel(self):
        j = self.trusted()
        with SSHSession("10.0.0.2", "admin", "pw", device_type="cisco_nxos", jump=j) as s:
            self.assertEqual(s.run("show version"), "SW1 uptime is 1 week\n")
        p = NETMIKO_CALLS[-1]
        self.assertEqual((p["host"], p["device_type"]), ("10.0.0.2", "cisco_nxos"))
        self.assertIsInstance(p["sock"], Channel)
        self.assertEqual(p["sock"].dest, ("10.0.0.2", 22))

    def test_discovery_via_jumphost(self):
        inv = {"seeds": ["core-sw1.corp.local"], "jumphost": {"host": "jump.lab", "username": "ops"},
               "credentials": [{"name": "default", "username": "admin"}], "probe_timeout": 3}
        d = Discovery(inv, {"default": "pw", "jumphost": "secret", "jumphost:trust": FP}, progress=lambda m: None,
                      data_dir=self.dir)
        self.assertIsNotNone(d.jump)
        self.assertEqual(d._resolve_seeds(), ["core-sw1.corp.local"])    # name is resolved by the jumphost
        with d.session("core-sw1.corp.local") as s:
            s.run("show version")
        self.assertEqual(W.opened[-1], ("core-sw1.corp.local", 22))
        d.close()

    def test_jump_error_stops_ip_fallback(self):
        W.auth_fail = True
        inv = {"jumphost": {"host": "jump.lab", "username": "ops"}, "probe_timeout": 3}
        d = Discovery(inv, {"jumphost:trust": FP}, progress=lambda m: None, data_dir=self.dir)
        self.assertIsNone(d._safe_collect(("SW", ["10.0.0.1", "10.0.0.2"])))
        self.assertEqual([e["ip"] for e in d.errors], ["10.0.0.1"])
        self.assertEqual(d.errors[0]["reason"], "jump")

    def test_check_before_scan(self):
        # Start scan: the host key is checked first, so the dialog can ask 'Trust this host key' (as Test connection)
        from switchtopo.server import _check_jumphost
        inv = {"jumphost": {"host": "jump.lab", "username": "ops"}}
        bad = _check_jumphost(inv, {"jumphost": "secret"}, None, self.dir)
        self.assertEqual(bad["reason"], "hostkey")
        self.assertEqual(bad["hostkey"], {"host": "jump.lab", "fingerprint": FP, "changed": False})
        self.assertIsNone(_check_jumphost(inv, {"jumphost": "secret", "jumphost:trust": FP}, None, self.dir))
        self.assertIsNone(_check_jumphost(inv, {"jumphost": "secret"}, None, self.dir))      # stored now
        self.assertIsNone(_check_jumphost({}, {}, None, self.dir))                            # no jumphost
        self.assertIsNone(_check_jumphost(inv, {}, "demo", self.dir))                         # demo

    def test_no_jumphost_in_demo(self):
        inv = {"jumphost": {"host": "jump.lab", "username": "ops"}}
        self.assertIsNone(Discovery(inv, {}, demo_dir="demo", progress=lambda m: None).jump)
        self.assertIsNone(Discovery({}, {}, progress=lambda m: None).jump)


if __name__ == "__main__":
    unittest.main()
