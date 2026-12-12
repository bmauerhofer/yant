"""Running config download, trunks/VLAN view, uplink utilization and inventory."""
import io
import os
import sys
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from switchtopo import configs, nxos, views  # noqa: E402
from switchtopo import parsers as P  # noqa: E402

IOS_TRUNK = """
Port        Mode             Encapsulation  Status        Native vlan
Te1/1/1     on               802.1q         trunking      1
Po1         desirable        n-802.1q       trunking      69

Port        Vlans allowed on trunk
Te1/1/1     1,10-42,69,99
Po1         1-4094

Port        Vlans allowed and active in management domain
Te1/1/1     1,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60,62,64,66,68,70,72
            ,74,76
Po1         1,10-42

Port        Vlans in spanning tree forwarding state and not pruned
Te1/1/1     none
Po1         1,10-42
"""

NX_TRUNK = """
--------------------------------------------------------------------------------
Port          Native  Status        Port
              Vlan                  Channel
--------------------------------------------------------------------------------
Eth1/49       1       trnk-bndl     Po1
Po1           1       trunking      --

--------------------------------------------------------------------------------
Port          Vlans Allowed on Trunk
--------------------------------------------------------------------------------
Po1           1-4094

--------------------------------------------------------------------------------
Port          STP Forwarding
--------------------------------------------------------------------------------
Po1           1,100-101
"""

IOSXE_VERSION = """Cisco IOS XE Software, Version 17.09.04a
ACC-SW9 uptime is 2 weeks, 1 day, 3 hours, 4 minutes
Uptime for this control processor is 2 weeks, 1 day, 3 hours, 6 minutes
System returned to ROM by Reload Command
System restarted at 09:14:22 CET Mon Nov 9 2026
System image file is "flash:packages.conf"
Last reload reason: Critical software exception, check bootflash:tracelogs

Switch Ports Model              SW Version        SW Image              Mode
------ ----- -----              ----------        ----------            ----
*    1 65    C9300-48P          17.09.04a         CAT9K_IOSXE           BUNDLE
"""


class TestParsers(unittest.TestCase):
    def test_trunk_ios(self):
        t = P.parse_interfaces_trunk(IOS_TRUNK)
        te, po = t["TenGigabitEthernet1/1/1"], t["Port-channel1"]
        self.assertEqual((te["native"], te["allowed"], te["forwarding"]), (1, "1,10-42,69,99", ""))
        self.assertTrue(te["active"].endswith(",74,76"))           # continuation line appended
        self.assertEqual((po["native"], po["status"]), (69, "trunking"))

    def test_trunk_nxos(self):
        t = P.parse_interfaces_trunk(NX_TRUNK)
        self.assertEqual(list(t), ["Port-channel1"])                # bundled member left out
        self.assertEqual(t["Port-channel1"]["forwarding"], "1,100-101")

    def test_vlan_sets(self):
        self.assertEqual(P.vlan_set("1,10-12,99"), {1, 10, 11, 12, 99})
        self.assertEqual(P.vlan_set(""), set())
        self.assertIsNone(P.vlan_set(None))
        self.assertEqual(P.vlan_ranges({1, 10, 11, 12, 99}), "1,10-12,99")

    def test_reload_info(self):
        v = P.parse_show_version(IOSXE_VERSION)
        self.assertEqual(v["reload_reason"], "Critical software exception, check bootflash:tracelogs")
        self.assertEqual(v["restarted_at"], "09:14:22 CET Mon Nov 9 2026")
        self.assertEqual(v["sw_mode"], "BUNDLE")                    # member table wins over the image file
        v = P.parse_show_version(IOSXE_VERSION.replace("BUNDLE", "").replace("packages.conf", "cat9k.bin"))
        self.assertEqual(v["sw_mode"], "BUNDLE")
        classic = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4\n" \
                  "SW1 uptime is 3 years\nSystem returned to ROM by power-on\n"
        v = P.parse_show_version(classic)
        self.assertEqual((v["reload_reason"], v.get("sw_mode")), ("power-on", None))

    def test_nxos_reload(self):
        v = nxos.parse_version("Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)\n"
                               "Last reset at 123456 usecs after Mon Jul 27 10:12:00 2026\n"
                               "  Reason: Reset Requested by CLI command reload\n")
        self.assertEqual(v["reload_reason"], "Reset Requested by CLI command reload")
        self.assertEqual(v["restarted_at"], "Mon Jul 27 10:12:00 2026")


class TestConfigs(unittest.TestCase):
    def test_mask(self):
        cfg = "\n".join([
            "hostname X", "enable secret 9 $9$abc", "username a privilege 15 password 7 0822",
            "password encryption aes", "snmp-server community S3cret RO", "snmp-server host 1.1.1.2 informs version 3 priv u",
            "tacacs server I", " key 7 0101", "key chain K", " key 1", "  key-string 7 AB",
            " standby 10 authentication md5 key-chain K", " standby 11 authentication Txt",
            " neighbor 10.0.0.1 password 7 1111", "crypto isakmp key PSK address 1.2.3.4", "line vty 0 4", " password 7 05",
            "snmp-server user admin network-admin auth md5 0xab priv aes-128 0xcd localizedkey", "    authentication md5 key-string H"])
        out, n = configs.mask(cfg)
        for secret in ("$9$abc", "0822", "S3cret", "0101", " AB", "Txt", "1111", "PSK", " 05", "0xab", "0xcd", "string H"):
            self.assertNotIn(secret, out, secret)
        for keep in ("password encryption aes", "key chain K", " key 1\n", "md5 key-chain K", "informs version 3 priv u"):
            self.assertIn(keep, out, keep)
        self.assertEqual(n, 11)

    def test_check_and_clean(self):
        self.assertIn("privilege 15", configs.check("% Invalid input detected at '^' marker."))
        self.assertIsNone(configs.check("Building configuration...\n\nversion 17.9\nhostname X\nend\n"))
        self.assertEqual(configs._clean("Building configuration...\n\nCurrent configuration : 9 bytes\n!\nhostname X\n"), "!\nhostname X\n")

    def test_job_zip(self):
        class Sess:
            def __init__(self, ip):
                self.ip = ip

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def run(self, cmd):
                assert cmd == "show running-config"
                if self.ip == "10.0.0.9":
                    return "% Invalid input detected at '^' marker."
                return f"version 17.9\nhostname SW-{self.ip}\nsnmp-server community secret RO\nend\n"

        class Disc:
            def session(self, ip, host=None):
                return Sess(ip)

            def close(self):
                pass

        jobs = configs.Jobs()
        jid = jobs.start(Disc(), [{"id": "A", "hostname": "SW-A", "ip": "10.0.0.1"}, {"id": "B", "ip": "10.0.0.9"}])
        for _ in range(100):
            if jobs.get(jid)["done"]:
                break
            time.sleep(0.02)
        st = configs.Jobs.status(jobs.get(jid))
        self.assertEqual(st["ready"], 1)
        self.assertNotIn("text", st["items"][0])
        name, text = configs.Jobs.file(jobs.get(jid), "A")
        self.assertTrue(name.startswith("SW-A_") and name.endswith(".cfg"))
        self.assertIn("community <removed> RO", text)
        zname, data = configs.Jobs.zip(jobs.get(jid))
        z = zipfile.ZipFile(io.BytesIO(data))
        self.assertEqual(sorted(n.split("_")[0] for n in z.namelist()), ["", "SW-A"])
        self.assertIn("B (10.0.0.9): no access", z.read("_README.txt").decode())


class TestDemoViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        from switchtopo import analysis
        cls.a = analysis.analyze(demo_topo()[0])

    def test_trunks(self):
        t = self.a["trunks"]
        self.assertTrue(t["have"])
        crit = [i for i in t["issues"] if i["level"] == "crit"]
        self.assertEqual(len(crit), 1)
        self.assertIn("not allowed on ACC-SW2 Te1/1/2: VLAN 50.", crit[0]["text"])
        self.assertTrue(any("native VLAN 69 ≠ 1" in i["text"] for i in t["issues"]))
        v50 = next(v for v in t["vlans"] if v["id"] == 50)
        self.assertEqual(sorted(v50["links"].values()), ["fwd", "fwd", "fwd", "one"])
        self.assertEqual(v50["level"], "crit")
        self.assertEqual(v50["root"], "CORE-SW1")
        v99 = next(v for v in t["vlans"] if v["id"] == 99)
        self.assertEqual(v99["unused_on"], ["ACC-SW1", "ACC-SW3", "DIST-SVL"])   # ACC-SW2: trunk to the unpolled ACC-SW4

    def test_uplinks(self):
        u = self.a["uplinks"]
        hot = sorted((x["a"], x["b"], round(x["max"])) for x in u["links"] if x["level"] == "crit")
        self.assertEqual(hot, [("ACC-SW2", "ACC-SW4", 94), ("ACC-SW3", "CORE-SW1", 88)])
        self.assertTrue(any("blocked by STP" in i["text"] for i in u["issues"]))
        o = {x["node"]: x for x in u["oversub"]}
        self.assertEqual((o["ACC-SW1"]["uplinks"], o["ACC-SW1"]["active"]), (2, 1))
        self.assertNotIn("CORE-SW1", o)

    def test_uplinks_equal_load(self):
        # several uplinks with the same utilization (e.g. all idle) must not break the analysis
        from test_routing import demo_topo
        from switchtopo import analysis
        t = demo_topo()[0]
        for n in t["nodes"]:
            for st in (n.get("ifstats") or {}).values():
                st["in_bps"] = st["out_bps"] = 0
        u = analysis.analyze(t)["uplinks"]
        self.assertFalse([x for x in u["links"] if x["level"]])

    def test_inventory(self):
        rows = {r["id"]: r for r in self.a["inventory"]["rows"]}
        self.assertEqual(len(rows), 9)
        w = rows["WLC-9800"]                                   # C9800 HA SSO pair: both chassis with serial number
        self.assertEqual((w["kind"], w["stack_type"], w["aps"]), ("wlc", "ha", 2))
        self.assertEqual(w["ha"]["ok"], True)
        self.assertEqual([(c["role"], c["serial"]) for c in w["chassis"]],
                         [("Active", "TTM2401A0W1"), ("Standby", "TTM2401B3K7")])
        self.assertEqual(rows["ACC-SW1"]["sw_mode"], "BUNDLE")
        self.assertTrue(rows["ACC-SW3"]["crash"])
        self.assertTrue(rows["ACC-SW2"]["odd_version"])
        self.assertFalse(rows["ACC-SW1"]["odd_version"])
        self.assertEqual((rows["ACC-SW2"]["members"], len(rows["ACC-SW2"]["serials"])), (2, 2))
        self.assertGreater(rows["ACC-SW2"]["ports_total"], 96)
        self.assertIsNone(rows["DC-N9K-1"]["sw_mode"])

    def test_inventory_exports(self):
        from switchtopo.server import _inventory_table
        from switchtopo.xlsx import workbook
        header, rows = _inventory_table({"analysis": self.a}, ["CORE-SW1", "ACC-SW1"])
        self.assertEqual([r[0] for r in rows], ["CORE-SW1", "ACC-SW1"])
        z = zipfile.ZipFile(io.BytesIO(workbook(header, rows)))
        sheet = z.read("xl/worksheets/sheet1.xml").decode()
        self.assertIn("<autoFilter ref=\"A1:O3\"/>", sheet)       # O: column "Note"
        self.assertIn("Last reload reason", sheet)


class TestSpeed(unittest.TestCase):
    def test_speed(self):
        self.assertEqual(views.speed_bps("10Gb/s"), 1e10)
        self.assertEqual(views.speed_bps("1000Mb/s"), 1e9)
        self.assertEqual(views.speed_bps("a-1000"), 1e9)
        self.assertEqual(views.speed_bps("10 Gb/s"), 1e10)
        self.assertIsNone(views.speed_bps("auto"))


if __name__ == "__main__":
    unittest.main()
