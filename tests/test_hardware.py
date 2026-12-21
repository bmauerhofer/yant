"""Hardware health: power supplies, fans, temperature, memory and crash files (invented outputs only)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "demo"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hardware_demo as HD  # noqa: E402
from switchtopo import hardware as HW  # noqa: E402
from switchtopo import share  # noqa: E402

INVALID = "                ^\n% Invalid input detected at '^' marker.\n"


def ids(lst, state=None):
    return [x["id"] for x in lst if state is None or x["state"] == state]


class TestStates(unittest.TestCase):
    def test_words(self):
        for txt, st in (("OK", "ok"), ("Good", "ok"), ("Normal", "ok"), ("GREEN", "ok"), ("DC OK", "ok"),
                        ("Not Present", "absent"), ("Absent", "absent"), ("n.a.", "absent"),
                        ("No Input Power", "fail"), ("Bad", "fail"), ("Shutdown", "fail"), ("Fail", "fail"),
                        ("Powered-Dn", "fail"), ("Major Alarm", "fail"), ("Minor Alarm", "warn"), ("YELLOW", "warn"),
                        ("Minor", "warn"), ("", None), ("front-to-back", None)):
            self.assertEqual(HW.state(txt), st, txt)


class TestEnvironment(unittest.TestCase):
    def test_older_ios_lines(self):
        e = HW.parse_environment(HD._C9200)
        self.assertEqual(ids(e["fans"], "ok"), ["FAN"])
        self.assertEqual(ids(e["psu"], "ok"), ["PS"])          # RPS is a separate device: not counted
        t = e["temps"][0]
        self.assertEqual((t["value"], t["warn"], t["crit"], t["state"]), (39.0, 60.0, 70.0, "ok"))

    def test_c9300_failed_power_supply(self):
        e = HW.parse_environment(HD._c9300(ps_b="No Input Power  ", ps_b_sys="Bad"))
        self.assertEqual(ids(e["psu"], "fail"), ["Sw1 PS-B"])
        self.assertEqual(ids(e["psu"], "ok"), ["Sw1 PS-A"])
        # the fan table of IOS-XE 17 and the 'FAN PS-1 is OK' lines that follow it directly
        self.assertEqual(ids(e["fans"]), ["Sw1 FAN 1", "Sw1 FAN 2", "Sw1 FAN 3", "FAN PS-1", "FAN PS-2"])
        inlet = next(t for t in e["temps"] if "Inlet" in t["id"])
        self.assertEqual((inlet["value"], inlet["warn"], inlet["crit"]), (33.0, 46.0, 56.0))
        hot = next(t for t in e["temps"] if "Hotspot" in t["id"])
        self.assertEqual(hot["crit"], 125.0)

    def test_c9300_empty_slot(self):
        e = HW.parse_environment(HD._c9300(ps_b=None))
        self.assertEqual(ids(e["psu"], "absent"), ["Sw1 PS-B"])

    def test_c9500_tables(self):
        e = HW.parse_environment(HD._c9500(58, "Minor"))
        self.assertEqual(ids(e["psu"], "ok"), ["PS0", "PS1"])
        self.assertEqual(len(e["fans"]), 4)                     # 'Fan States 0 1' per power supply
        core = next(t for t in e["temps"] if t["id"].startswith("Coretemp"))
        self.assertEqual((core["value"], core["state"]), (58.0, "warn"))
        self.assertEqual(len(e["temps"]), 3)                    # the voltage rows are not temperatures

    def test_nxos(self):
        e = HW.parse_environment(HD.nx_env("n1"))
        self.assertEqual(ids(e["psu"], "ok"), ["PS1", "PS2"])
        self.assertEqual(len(e["fans"]), 5)
        front = next(t for t in e["temps"] if t["id"] == "1 FRONT")
        self.assertEqual((front["value"], front["warn"], front["crit"]), (31.0, 70.0, 80.0))

    def test_nxos_failed_power_supply(self):
        txt = HD.nx_env("n2").replace("181 W        196 W        650 W     Ok", "0 W          0 W          650 W     Shutdown")
        self.assertEqual(ids(HW.parse_environment(txt)["psu"], "fail"), ["PS2"])

    def test_not_supported(self):
        self.assertIsNone(HW.parse_environment(INVALID))
        self.assertIsNone(HW.parse_environment(""))
        self.assertIsNone(HW.parse_environment("Some text without sensors\n"))


class TestMemoryAndCrash(unittest.TestCase):
    def test_memory(self):
        m = HW.parse_memory_ios(HD._mem(1452473032, 92))
        self.assertEqual(round(m["pct"]), 92)
        self.assertEqual(round(HW.parse_memory_nxos(HD.nx_memory("n1"))["pct"]), 87)
        self.assertIsNone(HW.parse_memory_ios(INVALID))
        self.assertIsNone(HW.parse_memory_nxos("CPU states  :   4.20% user\n"))

    def test_crash_files(self):
        c = HW.parse_crash_ios(HD.ios("a3")["dir crashinfo:"])
        self.assertEqual([x["date"][:10] for x in c], ["2026-11-12", "2026-11-12"])
        self.assertTrue(c[0]["name"].startswith("system-report"))        # newest first
        self.assertEqual(HW.parse_crash_ios(HD._dir()), [])                  # only the tracelogs folder
        old = HW.parse_crash_ios(HD.ios("a4")["dir flash: | include crashinfo"])
        self.assertEqual([x["name"] for x in old], ["crashinfo_ext"])       # not the crashinfo folder
        self.assertIsNone(HW.parse_crash_ios(HD.ios("a4")["dir crashinfo:"]))

    def test_cores(self):
        self.assertEqual(HW.parse_cores_nxos(HD.NX_CORES), [])
        c = HW.parse_cores_nxos(HD.NX_CORES + "1    1       1         ethpm            5234      2026-11-20 10:11:12\n")
        self.assertEqual(c, [{"name": "core of ethpm", "date": "2026-11-20 10:11:12"}])

    def test_collect_falls_back_to_older_commands(self):
        out = HD.ios("a4")
        calls = []

        def run(key, cmd):
            calls.append(cmd)
            return out.get(cmd, INVALID)
        d = {}
        HW.collect(d, run)
        self.assertEqual(calls, [HW.ENV_IOS, HW.ENV_IOS_OLD, HW.MEM_IOS, HW.CRASH_IOS, HW.CRASH_IOS_OLD])
        self.assertEqual(ids(d["hw"]["env"]["fans"]), ["FAN"])
        self.assertEqual(len(d["hw"]["crash"]), 1)


class TestAnalysis(unittest.TestCase):
    @staticmethod
    def topo(**hw):
        nodes = [{"id": k, "managed": True, "clock": "2026-11-24T08:05:12", "hw": v} for k, v in hw.items()]
        return {"generated": "2026-12-21T10:00:00", "nodes": nodes + [{"id": "OLD", "managed": True}]}

    def test_levels(self):
        hot = HW.parse_environment(HD._c9300(temp=57))            # inlet above the red threshold of 56 °C
        a = HW.analyze(self.topo(
            HOT={"env": hot, "mem": None, "crash": None},
            FULL={"env": None, "mem": HW.parse_memory_ios(HD._mem(1000000, 96)), "crash": []},
            NONE={"env": None, "mem": None, "crash": None}))
        n = a["nodes"]
        self.assertNotIn("OLD", n)                                   # scanned with an older version
        self.assertEqual(n["HOT"]["status"]["temp"], "crit")
        self.assertEqual(n["FULL"]["status"]["mem"], "crit")
        self.assertEqual(n["NONE"]["level"], "na")
        self.assertEqual(a["counts"]["no_data"], 1)
        self.assertTrue(any("above the red threshold of 56" in w["text"] for w in a["warnings"]))

    def test_crash_age_by_device_clock(self):
        recent = [{"name": "crashinfo_x", "date": "2026-11-12 03:14:52"}]
        old = [{"name": "crashinfo_y", "date": "2025-03-03 04:22:10"}]
        a = HW.analyze(self.topo(R={"env": None, "mem": None, "crash": recent}, O={"env": None, "mem": None, "crash": old}))
        lv = {w["node"]: w["level"] for w in a["warnings"]}
        self.assertEqual(lv, {"R": "warn", "O": "info"})
        self.assertEqual(a["counts"]["crash_recent"], 1)


class TestDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        cls.topo, _ = demo_topo()
        from switchtopo.analysis import analyze
        cls.A = analyze(cls.topo)["hardware"]

    def test_demo_findings(self):
        n = self.A["nodes"]
        self.assertEqual(n["ACC-SW3"]["level"], "crit")
        self.assertEqual(n["ACC-SW3"]["psu"]["fail"], ["Sw1 PS-B"])
        self.assertEqual(n["CORE-SW2"]["status"]["temp"], "warn")
        self.assertEqual(n["DC-N9K-1"]["status"]["mem"], "warn")
        self.assertEqual(n["WLC-9800"]["level"], "na")
        self.assertEqual(n["CORE-SW1"]["level"], "ok")
        lv = sorted((w["node"], w["kind"], w["level"]) for w in self.A["warnings"])
        self.assertEqual(lv, [("ACC-SW2", "crash", "info"), ("ACC-SW3", "crash", "warn"), ("ACC-SW3", "mem", "warn"),
                              ("ACC-SW3", "psu", "crit"), ("CORE-SW2", "temp", "warn"), ("DC-N9K-1", "mem", "warn")])

    def test_raw_data_not_in_export(self):
        self.assertIn("hw", share.NODE_DROP)        # the analysis carries what the page shows


class TestPage(unittest.TestCase):
    def test_wired_up(self):
        r = lambda n: share._read(n)  # noqa: E731
        self.assertIn('data-view="hardware"', r("index.html"))
        self.assertIn('id="nb-hardware"', r("index.html"))
        self.assertIn("function hwSide", r("app.js"))
        self.assertIn('"Hardware")', r("look.js"))
        self.assertIn('["Hardware", ["Hardware"]]', r("report.js"))
        self.assertIn("function ovHwCard", r("overview.js"))
        for f in ("look.js", "devtree.js", "overview.js", "palette.js"):
            self.assertIn('"ntp", "hardware", "errors"', r(f), f)


if __name__ == "__main__":
    unittest.main()
