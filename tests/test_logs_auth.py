"""Login test before the scan, stop after wrong logins in a row, log files with size limits."""
import io
import os
import shutil
import sys
import tempfile
import types
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import logs  # noqa: E402
from switchtopo.collector import SessionError, SSHSession  # noqa: E402
from switchtopo.discovery import Discovery, ScanAborted, ScanCancelled  # noqa: E402

DEMO = os.path.join(ROOT, "demo")


def disc(**inv):
    return Discovery(dict({"credentials": [{"username": "admin"}]}, **inv), demo_dir=DEMO, progress=lambda m: None)


class TestAuthGuard(unittest.TestCase):
    def test_three_in_a_row_stop(self):
        d = disc()
        d._login_result("10.0.0.1", "auth")
        d._login_result("10.0.0.2", "auth")
        self.assertIsNone(d.aborted)
        d._login_result("10.0.0.3", "auth")
        self.assertIn("3 logins in a row", d.aborted)
        self.assertIn("'admin'", d.aborted)
        self.assertTrue(d.cancelled.is_set())                  # running polls stop at the next command
        with self.assertRaises(SessionError):
            d._check("10.0.0.9")
        with self.assertRaises(ScanAborted):
            d._stop_if_cancelled()

    def test_success_raises_the_limit(self):
        """After one successful login the password is known to be right: rejections then mean 'other
        credentials on this device' and only auth_fail_limit_known (15) in a row stop the scan."""
        d = disc()
        for r in ("auth", "auth", None, "auth", "timeout", "auth", "auth"):
            d._login_result("10.0.0.1", r)
        self.assertIsNone(d.aborted)                           # 3 in a row (a timeout neither counts nor resets)
        for _ in range(11):
            d._login_result("10.0.0.1", "auth")
        self.assertIsNone(d.aborted)                           # 14
        self.assertTrue(d._login_result("10.0.0.1", "auth"))   # 15: stop; True = the user worked before
        self.assertIn("15 logins in a row", d.aborted)

    def test_known_limit_setting(self):
        d = disc(auth_fail_limit_known=0)                      # 0 = no stop once a login worked
        d._login_result("10.0.0.1")
        for _ in range(40):
            d._login_result("10.0.0.1", "auth")
        self.assertIsNone(d.aborted)

    def test_limit_setting(self):
        d = disc(auth_fail_limit=0)                            # 0 = off
        for _ in range(10):
            d._login_result("10.0.0.1", "auth")
        self.assertIsNone(d.aborted)
        d = disc(auth_fail_limit=1)
        d._login_result("10.0.0.1", "auth")
        self.assertTrue(d.aborted)

    def test_user_cancel_is_not_an_abort(self):
        d = disc()
        d.cancel()
        with self.assertRaises(ScanCancelled):
            d._stop_if_cancelled()


class TestPrecheck(unittest.TestCase):
    def fake(self, d, results):
        calls = []

        class S:
            def __init__(self, ip):
                self.ip = ip

            def __enter__(self):
                calls.append(self.ip)
                r = results.get(self.ip)
                if r:
                    raise SessionError(f"{self.ip}: {r}", r)
                return self

            def __exit__(self, *a):
                return False
        d._new_session = lambda ip, host=None: S(ip)
        return calls

    def test_wrong_password_stops_before_the_scan(self):
        d = disc()
        calls = self.fake(d, {"10.0.0.1": "auth"})
        d.precheck(["10.0.0.1", "10.0.0.2"])
        self.assertEqual(calls, ["10.0.0.1"])                 # no second login with the same wrong password
        self.assertIn("Login test failed on 10.0.0.1", d.aborted)
        self.assertIn("not started", d.aborted)

    def test_wrong_enable_secret(self):
        d = disc()
        self.fake(d, {"10.0.0.1": "enable"})
        d.precheck(["10.0.0.1"])
        self.assertIn("enable secret", d.aborted)

    def test_unreachable_seed_tries_the_next(self):
        d = disc()
        calls = self.fake(d, {"10.0.0.1": "timeout"})
        d.precheck(["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        self.assertEqual(calls, ["10.0.0.1", "10.0.0.2"])
        self.assertIsNone(d.aborted)

    def test_kept_session_is_reused(self):
        d = disc()
        d._keep = True
        calls = self.fake(d, {})
        d.precheck(["10.0.0.1"])
        with d.session("10.0.0.1") as s:                      # the polling uses the session of the login test
            self.assertEqual(s.ip, "10.0.0.1")
        self.assertEqual(calls, ["10.0.0.1"])
        self.assertEqual(d.logins, 1)

    def test_demo_scan_runs(self):
        tmp = tempfile.mkdtemp()
        try:
            import yaml
            with open(os.path.join(DEMO, "inventory.demo.yaml"), encoding="utf-8") as f:
                inv = yaml.safe_load(f)
            topo = Discovery(inv, demo_dir=DEMO, progress=lambda m: None).run(tmp)
            self.assertTrue(any(n.get("managed") for n in topo["nodes"]))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestLogFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_session_log_rotates(self):
        d = os.path.join(self.tmp, "s")
        p = logs.session_log(d, "10.0.0.1")
        with open(p, "a", encoding="utf-8") as f:
            f.write("x" * (logs.SESSION_MAX + 10))
        p2 = logs.session_log(d, "10.0.0.1")
        self.assertEqual(p, p2)
        self.assertTrue(os.path.isfile(p + ".1"))
        self.assertLess(os.path.getsize(p), 200)
        self.assertIn("login to 10.0.0.1", open(p, encoding="utf-8").read())
        self.assertTrue(logs.session_log(d, "a/../b").endswith("a_.._b.log"))    # no path from a host name

    def test_prune_oldest_first(self):
        d = os.path.join(self.tmp, "s")
        os.makedirs(d)
        for i in range(5):
            p = os.path.join(d, f"{i}.log")
            with open(p, "w") as f:
                f.write("x" * 1000)
            os.utime(p, (1000 + i, 1000 + i))
        self.assertEqual(logs.prune_sessions(d, limit=2500), 3)
        self.assertEqual(sorted(os.listdir(d)), ["3.log", "4.log"])

    def test_zip(self):
        with open(os.path.join(self.tmp, "yant.log"), "w") as f:
            f.write("app")
        with open(os.path.join(self.tmp, "yant.log.1"), "w") as f:
            f.write("old")
        logs.session_log(logs.session_dir(self.tmp), "10.0.0.1")
        z = zipfile.ZipFile(io.BytesIO(logs.zip_bytes(self.tmp, "version: 1")))
        self.assertEqual(sorted(z.namelist()), ["about.txt", "sessions/10.0.0.1.log", "yant.log", "yant.log.1"])

    def test_logs_are_not_scan_data(self):
        from switchtopo.store import Store
        s = Store(os.path.join(self.tmp, "data"), os.path.join(self.tmp, "inv.yaml"))
        os.makedirs(os.path.join(s.data_dir, "logs", "sessions"))
        for n in ("yant.log", "yant.log.2", "topology.json"):
            with open(os.path.join(s.data_dir, n), "w") as f:
                f.write("{}")
        self.assertEqual(s._data_entries(), ["topology.json"])   # not archived, not deleted with the scan data

    def test_ssh_session_uses_the_log(self):
        seen = {}

        def connect(**params):
            seen.update(params)
            raise RuntimeError("stop")
        fake = types.ModuleType("netmiko")
        fake.ConnectHandler = connect
        old = sys.modules.get("netmiko")
        sys.modules["netmiko"] = fake
        try:
            d = os.path.join(self.tmp, "s")
            with self.assertRaises(SessionError):
                SSHSession("127.0.0.1", "u", "p", log_dir=d).__enter__()
            self.assertEqual(seen["session_log"], os.path.join(d, "127.0.0.1.log"))
            self.assertEqual(seen["session_log_file_mode"], "append")
            seen.clear()
            with self.assertRaises(SessionError):
                SSHSession("127.0.0.1", "u", "p").__enter__()       # config backup etc.: no session log
            self.assertNotIn("session_log", seen)
        finally:
            if old is None:
                sys.modules.pop("netmiko", None)
            else:
                sys.modules["netmiko"] = old

    def test_session_logs_setting(self):
        self.assertIsNone(Discovery({"session_logs": False}, demo_dir=DEMO, log_dir="x").log_dir)
        self.assertEqual(Discovery({}, demo_dir=DEMO, log_dir="x").log_dir, "x")


if __name__ == "__main__":
    unittest.main()
