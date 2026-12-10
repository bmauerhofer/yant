"""NTP sync status: prefix of 'show clock detail' (IOS), 'show ntp peer-status' (NX-OS), analysis and demo."""
import datetime
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from switchtopo import analysis as A  # noqa: E402
from switchtopo import nxos  # noqa: E402
from switchtopo import parsers as P  # noqa: E402

# real output with 'exec prompt timestamp' (header in front of the output)
REAL = """Load for five secs: 7%/0%; one minute: 4%; five minutes: 4%
Time source is NTP, 22:04:01.028 CET Tue Dec 1 2026
------------------ show clock  ------------------

22:04:01.028 CET Tue Dec 1 2026
"""


class TestClockDetail(unittest.TestCase):
    def test_real_output(self):
        self.assertEqual(P.parse_clock_detail(REAL), {"status": "ok", "source": None})
        self.assertEqual(P.parse_show_clock(REAL), datetime.datetime(2026, 12, 1, 22, 4, 1))
        out = REAL + "Time source is NTP\n"          # 'show clock detail' adds the source line
        self.assertEqual(P.parse_clock_detail(out), {"status": "ok", "source": "NTP"})

    def test_prefixes(self):
        self.assertEqual(P.parse_clock_detail("*01:12:44.123 UTC Mon Mar 1 1993\nNo time source\n"),
                         {"status": "never", "source": None})
        self.assertEqual(P.parse_clock_detail(".22:01:37.400 CET Tue Dec 1 2026\nTime source is NTP\n")["status"], "lost")
        self.assertEqual(P.parse_clock_detail("*10:00:00.000 CET Tue Dec 1 2026\nTime source is hardware calendar\n"),
                         {"status": "never", "source": "hardware calendar"})
        self.assertEqual(P.parse_show_clock(".22:01:37.400 CET Tue Dec 1 2026\n"), datetime.datetime(2026, 12, 1, 22, 1, 37))

    def test_errors(self):
        self.assertIsNone(P.parse_clock_detail("                ^\n% Invalid input detected at '^' marker.\n"))
        self.assertIsNone(P.parse_clock_detail(""))


PEERS = """Total peers : 2
* - selected for sync, + -  peer mode(active),
- - peer mode(passive), = - polled in client mode
    remote                                 local                                   st   poll   reach delay   vrf
-----------------------------------------------------------------------------------------------------------------
*10.0.0.5                                  10.0.0.21                                2   64     377   0.00115 management
=10.0.0.6                                  10.0.0.21                                3   64     377   0.0014  management
"""


class TestNxos(unittest.TestCase):
    def test_peers(self):
        p = nxos.parse_ntp_peers(PEERS)
        self.assertEqual([(x["peer"], x["selected"], x["stratum"]) for x in p], [("10.0.0.5", True, 2), ("10.0.0.6", False, 3)])
        self.assertEqual(nxos.ntp_status("Time source is NTP\n08:05:12.331 CET Tue Nov 24 2026\n", PEERS),
                         {"status": "ok", "source": "NTP", "peers": ["10.0.0.5", "10.0.0.6"], "sync_peer": "10.0.0.5"})

    def test_not_selected_and_none(self):
        self.assertEqual(nxos.ntp_status("", PEERS.replace("*10.0.0.5", "=10.0.0.5"))["status"], "lost")
        self.assertEqual(nxos.ntp_status("", "Total peers : 0\n")["status"], "never")
        self.assertIsNone(nxos.ntp_status("", "% Invalid command at '^' marker.\n"))


class TestAnalysis(unittest.TestCase):
    def test_counts_and_warnings(self):
        topo = {"nodes": [{"id": "A", "managed": True, "ntp": {"status": "ok", "source": "NTP"}},
                          {"id": "B", "managed": True, "ntp": {"status": "lost", "source": "NTP"}},
                          {"id": "C", "managed": True, "ntp": {"status": "never", "source": None}},
                          {"id": "D", "managed": True},
                          {"id": "E", "managed": False}], "links": []}
        r = A.analyze_ntp(topo)
        self.assertEqual(r["counts"], {"ok": 1, "lost": 1, "never": 1, "unknown": 1})
        self.assertNotIn("E", r["nodes"])
        self.assertEqual([(w["node"], w["level"]) for w in r["warnings"]], [("B", "warn"), ("C", "crit")])


class TestDemo(unittest.TestCase):
    def test_demo(self):
        from test_routing import demo_topo
        topo = demo_topo()[0]
        ntp = A.analyze_ntp(topo)["nodes"]
        self.assertEqual(ntp["ACC-SW1"]["status"], "ok")          # with 'exec prompt timestamp' header
        self.assertEqual(ntp["ACC-SW2"]["status"], "lost")
        self.assertEqual((ntp["ACC-SW3"]["status"], ntp["ACC-SW3"]["source"]), ("never", "hardware calendar"))
        self.assertEqual(ntp["CORE-SW1"]["status"], "ok")
        self.assertEqual((ntp["DC-N9K-1"]["status"], ntp["DC-N9K-1"]["sync_peer"]), ("ok", "10.0.0.2"))
        self.assertTrue(ntp["ACC-SW1"]["clock"].startswith("2026-11-24T08:"))

    def tearDown(self):
        # the demo returns variant '#2' on repeated calls: leave no counts behind for the following tests
        from switchtopo.collector import DemoSession
        DemoSession._calls.clear()


if __name__ == "__main__":
    unittest.main()
