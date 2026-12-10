"""Default gateway = neighbour that was not polled (Layer 3 switch whose CDP address is outside the scope).

Case from a real network: SW-HEERENBERG-DS4-01 reports 192.168.65.230 (Vlan1) via CDP – outside the scope –,
but is also the default gateway 10.65.100.254 (Vlan100) of the other switches.
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo.collector import DemoSession, slug  # noqa: E402
from switchtopo.discovery import Discovery  # noqa: E402

GW, GW_MAC = "10.65.100.254", "7c21.0e12.3446"


def cdp(dev_id, ip, platform, caps, local, remote):
    return (f"-------------------------\nDevice ID: {dev_id}\nEntry address(es): \n  IP address: {ip}\n"
            f"Platform: {platform},  Capabilities: {caps}\nInterface: {local},  Port ID (outgoing port): {remote}\n"
            f"Holdtime : 150 sec\n\nVersion :\nCisco IOS Software\n\nManagement address(es): \n  IP address: {ip}\n\n")


def version(host, model="C9300-24P"):
    return (f"Cisco IOS XE Software, Version 17.09.04a\n{host} uptime is 2 weeks, 1 day, 3 hours, 4 minutes\n"
            f"cisco {model} (X86) processor with 1419969K/6147K bytes of memory.\n"
            f"Processor board ID FOC1234X0{len(host)}\nModel Number                       : {model}\n")


def ipbrief(rows):
    return "Interface              IP-Address      OK? Method Status                Protocol\n" + \
        "".join(f"{i:<22} {a:<15} YES NVRAM  up                    up      \n" for i, a in rows)


class Net:
    """Small simulated network: SW-A (seed) – Gi1/1/2 – SW-B (gateway, CDP address outside the scope)."""

    def __init__(self, b_reachable=True, b_hostname="SW-B", gw_vendor_mac=GW_MAC):
        self.dir = tempfile.mkdtemp()
        DemoSession._calls.clear()
        a = {
            "show version": version("SW-A"), "_hostname": "SW-A",
            "show cdp neighbors detail": cdp("SW-B.corp.local", "192.168.65.230", "cisco C9300-24P",
                                             "Router Switch IGMP", "GigabitEthernet1/1/2", "GigabitEthernet1/1/1"),
            "show ip interface brief": ipbrief([("Vlan100", "10.65.100.232")]),
            "show ip default-gateway": f"{GW}\n",
            f"show ip arp {GW}": (f"Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
                                  f"Internet  {GW}            3   {gw_vendor_mac}  ARPA   Vlan100\n"),
            f"show mac address-table address {gw_vendor_mac}": (
                "          Mac Address Table\n-------------------------------------------\n\n"
                "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n"
                f" 100    {gw_vendor_mac}    DYNAMIC     Gi1/1/2\nTotal Mac Addresses for this criterion: 1\n"),
        }
        self.write("10.65.100.232", a)
        if b_reachable:
            self.write(GW, {
                "show version": version(b_hostname), "_hostname": b_hostname,
                "show cdp neighbors detail": cdp("SW-A.corp.local", "10.65.100.232", "cisco C9300-24P",
                                                 "Switch IGMP", "GigabitEthernet1/1/1", "GigabitEthernet1/1/2"),
                "show ip interface brief": ipbrief([("Vlan1", "192.168.65.230"), ("Vlan100", GW),
                                                    ("Vlan101", "10.65.1.254")]),
            })

    def write(self, ip, files):
        d = os.path.join(self.dir, "devices", ip)
        os.makedirs(d, exist_ok=True)
        for cmd, txt in files.items():
            name = "_hostname.txt" if cmd == "_hostname" else slug(cmd)
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(txt)

    def scan(self, **inv):
        msgs = []
        base = {"seeds": ["10.65.100.232"], "scope": ["10.65.0.0/16"], "probe_timeout": 0}
        base.update(inv)
        d = Discovery(base, {}, demo_dir=self.dir, progress=msgs.append)
        topo = d.run(os.path.join(self.dir, "data"))
        return topo, msgs, d

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class GatewayNeighbor(unittest.TestCase):
    def tearDown(self):
        self.net.close()
        DemoSession._calls.clear()

    def nodes(self, topo):
        return {n["id"]: n for n in topo["nodes"]}

    def test_login_via_gateway_ip(self):
        self.net = Net()
        topo, msgs, d = self.net.scan()
        n = self.nodes(topo)
        self.assertTrue(n["SW-B"]["managed"])
        self.assertEqual(n["SW-B"]["ip"], GW)
        self.assertTrue(n["SW-B"]["login_via_gateway"])
        self.assertIn("SW-A", n["SW-B"]["gateway_for"])
        self.assertFalse([x for x in n if x.startswith("Gateway")])          # no extra gateway box
        self.assertEqual(len([l for l in topo["links"] if {l["a"], l["b"]} == {"SW-A", "SW-B"}]), 1)
        self.assertTrue(any("presumably SW-B" in m for m in msgs))

    def test_login_fails_gateway_assigned_to_neighbor(self):
        self.net = Net(b_reachable=False)
        topo, msgs, d = self.net.scan()
        n = self.nodes(topo)
        b = n["SW-B"]
        self.assertFalse(b.get("managed"))
        self.assertEqual(b["gateway_ips"], [GW])
        self.assertIn(GW, b["suggested_ips"])
        self.assertIn("SW-A", b["gateway_for"])
        self.assertIn("presumably an SVI", b["gateway_assumed"])
        self.assertFalse([x for x in n if x.startswith("Gateway")])
        self.assertEqual(b["access"]["status"], "timeout")      # the attempt via the gateway IP is visible

    def test_other_device_answers(self):
        self.net = Net(b_hostname="FW-CORE")
        topo, msgs, d = self.net.scan()
        n = self.nodes(topo)
        self.assertFalse(n["SW-B"].get("managed"))
        self.assertNotIn("FW-CORE", n)
        self.assertTrue(any("is FW-CORE, not SW-B" in m for m in msgs))
        gwb = [x for x in n if x.endswith(GW)]
        self.assertEqual(len(gwb), 1)
        link = next(l for l in topo["links"] if gwb[0] in (l["a"], l["b"]))
        self.assertIn("SW-B", (link["a"], link["b"]))                       # drawn behind SW-B, not at SW-A

    def test_firewall_mac_stays_separate_behind_neighbor(self):
        self.net = Net(b_reachable=False, gw_vendor_mac="0009.0f11.2201")   # Fortinet OUI
        topo, msgs, d = self.net.scan()
        n = self.nodes(topo)
        fw = [x for x in n if x.startswith("Fortinet")]
        self.assertEqual(len(fw), 1)
        self.assertEqual(n[fw[0]]["type"], "firewall")
        link = next(l for l in topo["links"] if fw[0] in (l["a"], l["b"]))
        self.assertIn("SW-B", (link["a"], link["b"]))
        self.assertNotIn("gateway_ips", n["SW-B"])

    def test_fixed_ip_has_priority(self):
        self.net = Net()
        topo, msgs, d = self.net.scan(devices=[{"hostname": "SW-B", "ip": GW}])
        n = self.nodes(topo)
        self.assertTrue(n["SW-B"]["managed"])
        self.assertFalse(n["SW-B"].get("login_via_gateway"))      # polled directly in the crawl
        self.assertFalse(any("trying to log in via" in m for m in msgs))

    def test_quick_scan_keeps_gateway_ip(self):
        self.net = Net()
        topo, _, _ = self.net.scan()
        DemoSession._calls.clear()
        msgs = []
        d = Discovery({"seeds": ["10.65.100.232"], "scope": ["10.65.0.0/16"], "probe_timeout": 0}, {},
                      demo_dir=self.net.dir, progress=msgs.append, previous=topo)
        t2 = d.run(os.path.join(self.net.dir, "data"))
        self.assertTrue(self.nodes(t2)["SW-B"]["managed"])
        self.assertFalse(any("trying to log in via" in m for m in msgs))


class FixedIpApi(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        from switchtopo.store import Store
        p = os.path.join(self.dir, "inventory.yaml")
        with open(p, "w") as f:
            f.write("seeds: [10.0.0.2]\ndevices:\n  - ip: 10.0.0.1\n    name: FW-01\n    type: firewall\n"
                    "  - hostname: LEAF-7\n    device_type: cisco_nxos\n")
        self.store = Store(os.path.join(self.dir, "data"), p)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_set_and_remove(self):
        from switchtopo.server import _set_device_ip, _fixed_ips
        r = _set_device_ip(self.store, "SW-HEERENBERG-DS4-01", GW)
        self.assertEqual(r["fixed_ips"]["sw-heerenberg-ds4-01"], GW)
        _set_device_ip(self.store, "LEAF-7", "10.0.0.47")
        inv = self.store.inventory()
        self.assertEqual(next(e for e in inv["devices"] if e.get("hostname") == "LEAF-7"),
                         {"hostname": "LEAF-7", "device_type": "cisco_nxos", "ip": "10.0.0.47"})
        _set_device_ip(self.store, "sw-heerenberg-ds4-01", "")               # automatic again: entry removed
        _set_device_ip(self.store, "LEAF-7", "")                             # device_type stays
        inv = self.store.inventory()
        self.assertEqual(_fixed_ips(inv), {"fw-01": "10.0.0.1"})
        self.assertIn({"hostname": "LEAF-7", "device_type": "cisco_nxos"}, inv["devices"])
        with self.assertRaises(ValueError):
            _set_device_ip(self.store, "X", "10.0.0.300")

    def test_quick_scan_uses_fixed_ip_first(self):
        prev = {"nodes": [{"id": "SW-B", "ip": "192.168.65.230", "managed": True, "ips": []}]}
        msgs = []
        d = Discovery({"seeds": ["10.9.9.9"], "probe_timeout": 0, "devices": [{"hostname": "SW-B", "ip": GW}]}, {},
                      demo_dir=self.dir, progress=msgs.append, previous=prev)
        seen = []
        d._safe_collect = lambda item, early=None: seen.append(item) and None
        d.crawl()
        self.assertIn(("SW-B", [GW, "192.168.65.230"]), seen)


if __name__ == "__main__":
    unittest.main()
