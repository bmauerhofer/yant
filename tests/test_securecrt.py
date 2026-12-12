import csv
import io
import unittest
import xml.etree.ElementTree as ET

from switchtopo import securecrt as crt


def topo():
    nodes = [
        {"id": "CORE-1", "hostname": "CORE-1", "ip": "10.0.0.1", "type": "switch", "managed": True, "platform": "C9500-16X"},
        {"id": "ACC-1", "hostname": "ACC-1", "ip": "10.0.0.11", "type": "switch", "managed": True, "platform": "WS-C2960X-48FPD-L"},
        {"id": "ACC-2", "hostname": "ACC-1", "ip": "10.0.0.12", "type": "switch", "managed": True, "platform": "C9300-48P"},
        {"id": "WLC", "hostname": "WLC", "ip": "10.0.0.20", "type": "wlc", "managed": True, "platform": "C9800-40-K9"},
        {"id": "N9K", "hostname": "N9K/a", "ip": "10.0.0.31", "type": "switch", "managed": True, "platform": "N9K-C93180YC-FX"},
        {"id": "AP1", "ip": "10.1.0.5", "type": "ap", "managed": True},
        {"id": "PH1", "ip": "10.2.0.5", "type": "phone"},
        {"id": "OLD", "hostname": "OLD", "ip": "10.0.0.30", "type": "switch", "access": {"status": "auth"}, "platform": "WS-C3850-24T"},
        {"id": "NOIP", "hostname": "NOIP", "type": "switch", "access": {"status": "no_ip"}},
        {"id": "PC", "ip": "10.3.0.5", "type": "endpoint"},
    ]
    info = {"CORE-1": {"tier": 1}, "ACC-1": {"tier": 3}, "ACC-2": {"tier": 3}, "WLC": {"tier": 2}, "N9K": {"tier": 0.5}}
    return {"nodes": nodes, "tier_info": info, "two_tier": False}


class SecureCRTTest(unittest.TestCase):
    def test_polled_only_without_aps(self):
        r = crt.sessions(topo())
        ids = {s["id"] for s in r["sessions"]}
        self.assertEqual(ids, {"CORE-1", "ACC-1", "ACC-2", "WLC", "N9K"})
        self.assertEqual(r["excluded"]["aps"], 1)
        self.assertEqual(r["excluded"]["phones"], 1)
        self.assertEqual(r["excluded"]["not_polled"], 2)

    def test_not_polled_optional(self):
        r = crt.sessions(topo(), {"np": True})
        s = {x["id"]: x for x in r["sessions"]}
        self.assertEqual(s["OLD"]["path"], ["YANT", "Not polled"])
        self.assertNotIn("NOIP", s)
        self.assertEqual(r["excluded"]["no_ip"], 1)

    def test_folders(self):
        s = {x["id"]: x["path"] for x in crt.sessions(topo())["sessions"]}
        self.assertEqual(s["CORE-1"], ["YANT", "Core"])
        self.assertEqual(s["ACC-1"], ["YANT", "Access"])
        self.assertEqual(s["WLC"], ["YANT", "WLC"])
        self.assertEqual(s["N9K"], ["YANT", "Datacenter core"])
        m = {x["id"]: x["path"][-1] for x in crt.sessions(topo(), {"folders": "model"})["sessions"]}
        self.assertEqual((m["ACC-1"], m["ACC-2"], m["N9K"]), ("C2960X", "C9300", "N9K"))
        f = crt.sessions(topo(), {"folders": "flat", "top": "Net"})["sessions"]
        self.assertTrue(all(x["path"] == ["Net"] for x in f))

    def test_names_clean_and_unique(self):
        s = {x["id"]: x["name"] for x in crt.sessions(topo(), {"folders": "flat"})["sessions"]}
        self.assertEqual(s["N9K"], "N9K_a")                       # no '/' in a session name
        self.assertEqual(sorted([s["ACC-1"], s["ACC-2"]]), ["ACC-1", "ACC-1 (10.0.0.12)"])
        h = {x["id"]: (x["name"], x["host"]) for x in crt.sessions(topo(), {"name": "host_ip", "host": "dns"})["sessions"]}
        self.assertEqual(h["CORE-1"], ("CORE-1 (10.0.0.1)", "CORE-1"))

    def test_options_reject_unknown(self):
        o = crt.options({"folders": "evil", "name": "x", "host": "y", "np": "1", "user": " admin ", "top": "a/b"})
        self.assertEqual((o["folders"], o["name"], o["host"], o["np"], o["user"], o["top"]),
                         ("tier", "host", "ip", True, "admin", "a_b"))

    def test_xml(self):
        x = crt.to_xml(crt.sessions(topo(), {"user": 'ad"m<in'})["sessions"])
        root = ET.fromstring(x)
        self.assertEqual(root.tag, "VanDyke")
        acc = root.find("./key[@name='Sessions']/key[@name='YANT']/key[@name='Access']")
        names = [k.get("name") for k in acc.findall("key")]
        self.assertEqual(names, ["ACC-1", "ACC-1 (10.0.0.12)"])
        k = acc.find("key[@name='ACC-1']")
        self.assertEqual(k.find("string[@name='Hostname']").text, "10.0.0.11")
        self.assertEqual(k.find("string[@name='Protocol Name']").text, "SSH2")
        self.assertEqual(k.find("dword[@name='[SSH2] Port']").text, "22")
        self.assertEqual(k.find("string[@name='Username']").text, 'ad"m<in')
        self.assertNotIn(b"Password", x)
        none = ET.fromstring(crt.to_xml(crt.sessions(topo())["sessions"]))
        self.assertIsNone(none.find(".//string[@name='Username']"))

    def test_csv(self):
        rows = list(csv.reader(io.StringIO(crt.to_csv(crt.sessions(topo(), {"user": "a,b"})["sessions"]).decode())))
        self.assertEqual(rows[0], ["session_name", "hostname", "protocol", "port", "username", "folder"])
        r = {x[0]: x for x in rows[1:]}
        self.assertEqual(r["CORE-1"], ["CORE-1", "10.0.0.1", "SSH2", "22", "a,b", "YANT/Core"])

    def test_preview(self):
        p = crt.preview(topo())
        self.assertEqual(p["count"], 5)
        self.assertIn("YANT / Access", [f["path"] for f in p["folders"]])


if __name__ == "__main__":
    unittest.main()
