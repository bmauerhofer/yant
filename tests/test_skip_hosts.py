"""Neighbours that are not logged in to: UCS fabric interconnects and 'Do not log in to' (skip_hosts).
Plus the clearer error texts for a closed connection and a refused SSH key exchange."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.collector import classify  # noqa: E402
from switchtopo.discovery import Discovery, name_excluded, skip_patterns  # noqa: E402
from switchtopo.server import _scan_params  # noqa: E402


def nb(host, ip, platform="cisco WS-C3850-48P", caps=("Switch",)):
    return {"hostname": host, "ip": ip, "ips": [ip], "mgmt_ips": [], "capabilities": list(caps), "platform": platform,
            "protocol": "cdp", "local_if": "Gi1/0/1", "remote_if": "Eth1/1"}


class Store:
    def __init__(self, **inv):
        self.inv = dict({"seeds": ["10.0.0.1"]}, **inv)

    def inventory(self):
        return self.inv


BASE = {"seeds": "10.0.0.1", "username": "u", "password": "p"}


class TestSkip(unittest.TestCase):
    def test_patterns(self):
        self.assertEqual(skip_patterns("lab*, storage*\n*Aruba*;x"), ["lab*", "storage*", "*aruba*", "x"])
        self.assertEqual(skip_patterns(["A*", " "]), ["a*"])
        p = skip_patterns("lab*, *aruba*")
        self.assertTrue(name_excluded("lab04sw-adm0", p))
        self.assertTrue(name_excluded("lab01sw-adm01.corp.local", p))      # with domain
        self.assertTrue(name_excluded("floor1-ARUBA-02", p))                  # case-insensitive
        self.assertFalse(name_excluded("acc-sw71", p))
        self.assertFalse(name_excluded("x", []))

    def test_ucs_and_excluded_not_queued(self):
        d = Discovery({"probe_timeout": 0, "skip_hosts": ["storage*"]}, progress=lambda m: None)
        t = d._neighbor_targets({"cdp": [nb("ucs1-A", "10.0.2.121", "UCS-FI-6454", ("Router", "Switch")),
                                         nb("storage-sw3", "10.0.3.224", "N9K-C9364C"),
                                         nb("acc-sw12", "10.0.6.112")], "lldp": []})
        self.assertEqual([x[0] for x in t], ["acc-sw12"])
        self.assertEqual(d._not_polled, {"ucs1-a": "ucs", "storage-sw3": "excluded"})

    def test_fixed_ip_wins(self):
        d = Discovery({"probe_timeout": 0, "skip_hosts": ["storage*"],
                       "devices": [{"hostname": "storage-sw3", "ip": "10.0.3.224"}]}, progress=lambda m: None)
        t = d._neighbor_targets({"cdp": [nb("storage-sw3", "10.0.3.224", "N9K-C9364C")], "lldp": []})
        self.assertEqual([x[0] for x in t], ["storage-sw3"])

    def test_dialog(self):
        inv, _ = _scan_params(Store(), dict(BASE, skip_hosts="lab*, storage*"), None)
        self.assertEqual(inv["skip_hosts"], ["lab*", "storage*"])
        inv, _ = _scan_params(Store(skip_hosts=["a*"]), dict(BASE), None)          # not sent: kept
        self.assertEqual(inv["skip_hosts"], ["a*"])
        inv, _ = _scan_params(Store(skip_hosts=["a*"]), dict(BASE, skip_hosts=""), None)
        self.assertEqual(inv["skip_hosts"], [])
        with self.assertRaises(ValueError):
            _scan_params(Store(), dict(BASE, skip_hosts="10.0.0.0/24"), None)


class TestErrorTexts(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify(EOFError()), "closed")
        self.assertEqual(classify(ValueError("p must be exactly 1024, 2048, 3072, or 4096 bits long")), "kex")

    def test_empty_message_does_not_crash(self):
        from switchtopo.collector import SSHSession, SessionError
        import netmiko  # noqa: F401  (skip below if missing)
        s = SSHSession.__new__(SSHSession)
        s.params, s.jump, s.log_dir, s.host, s.open_timeout = {"port": 22, "secret": None}, None, None, "10.9.9.9", 1

        import switchtopo.collector as C
        orig = netmiko.ConnectHandler
        orig_probe = C.probe_ssh
        try:
            def boom(**kw):
                raise EOFError()
            netmiko.ConnectHandler = boom
            C.probe_ssh = lambda *a, **k: None
            with self.assertRaises(SessionError) as cm:
                s.__enter__()
            self.assertEqual(cm.exception.reason, "closed")
            self.assertIn("connection closed (EOFError)", str(cm.exception))
        finally:
            netmiko.ConnectHandler = orig
            C.probe_ssh = orig_probe


if __name__ == "__main__":
    unittest.main()
