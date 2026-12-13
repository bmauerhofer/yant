"""Internet exit: target check, traceroute output, evaluation, changes by hand, live output, server API."""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import internet as I  # noqa: E402
from switchtopo.collector import DemoSession, SSHSession  # noqa: E402
from switchtopo.server import make_handler  # noqa: E402
from switchtopo.store import Store  # noqa: E402


def sw(nid, ip, ips=(), gw=None, rib=None, **k):
    n = {"id": nid, "type": "switch", "ip": ip, "managed": True, "gateways": [gw] if gw else [],
         "interfaces_ip": {f"Vlan{i}": a for i, a in enumerate([ip, *ips])}}
    if rib is not None:
        n["rib"] = {"default": [{"prefix": "0.0.0.0/0", "code": "S", "proto": "static", "iface": None,
                                 "nh": [{"ip": x, "iface": None} for x in rib]}]}
    return dict(n, **k)


def dev(nid, ip, typ="firewall", **k):
    return dict({"id": nid, "type": typ, "ip": ip, "managed": False}, **k)


def trace(start, *hops, **k):
    return dict({"from": start, "target": "8.8.8.8", "command": "traceroute 8.8.8.8", "at": "2026-12-13T10:00:00",
                 "hops": [{"n": i + 1, "ips": [h] if h else [], "ms": 1.0, "flag": None} for i, h in enumerate(hops)]}, **k)


# access -> core -> firewall (not polled)
NET = {"generated": "2026-12-12T10:00:00", "links": [],
       "nodes": [sw("ACC", "10.0.0.11", gw="10.0.0.2"), sw("CORE", "10.0.0.2", ["10.1.0.1"], gw="10.0.0.1"),
                 dev("FW", "10.0.0.1")]}


def one(topo, state=None):
    b = I.build(topo, state)
    assert len(b["exits"]) == 1, b["exits"]
    return b["exits"][0]


class TestTarget(unittest.TestCase):
    def test_only_public_ipv4(self):
        for ok in ("8.8.8.8", " 1.1.1.1 ", "172.32.0.1", "100.128.0.1", "193.99.144.80"):
            self.assertEqual(I.check_target(ok), ok.strip())
        self.assertEqual(I.check_target(""), "8.8.8.8")
        for bad in ("10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
                    "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255", "0.0.0.0", "192.0.2.1", "2001:4860:4860::8888",
                    "google.com", "8.8.8.8 | redirect flash:x", "8.8.8.8\nreload", "8.8.8", "008.8.8.8", "8.8.8.8/32"):
            with self.assertRaises(ValueError, msg=bad):
                I.check_target(bad)

    def test_commands(self):
        self.assertEqual([c for c, _ in I.commands("8.8.8.8")],
                         ["traceroute 8.8.8.8 numeric timeout 1 probe 1 ttl 1 15", "traceroute 8.8.8.8"])
        self.assertEqual([c for c, _ in I.commands("8.8.8.8", nxos=True)], ["traceroute 8.8.8.8"])


class TestParse(unittest.TestCase):
    def test_ios(self):
        t = ("Type escape sequence to abort.\r\nTracing the route to 8.8.8.8\r\nVRF info: (vrf in name/id, vrf out name/id)\r\n"
             "  1 10.0.0.1 1 msec\r\n  2  *\r\n  3 62.1.2.3 [AS 3320] [MPLS: Label 24 Exp 0] 12 msec\r\n"
             "    62.1.2.4 [AS 3320] 14 msec\r\n  4 10.9.9.9 !A\r\nCORE#")
        self.assertEqual([(h["n"], h["ips"], h["ms"], h["flag"]) for h in I.parse_hops(t)],
                         [(1, ["10.0.0.1"], 1.0, None), (2, [], None, None), (3, ["62.1.2.3", "62.1.2.4"], 12.0, None),
                          (4, ["10.9.9.9"], None, "!A")])

    def test_nxos_and_names(self):
        t = ("traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 40 byte packets\n 1  10.0.0.1 (10.0.0.1)  1.21 ms  0.8 ms  0.7 ms\n"
             " 2  * * *\n 3  dns.google (8.8.8.8)  9 ms *  8 ms\n")
        self.assertEqual([h["ips"] for h in I.parse_hops(t)], [["10.0.0.1"], [], ["8.8.8.8"]])

    def test_running_line_is_incomplete(self):
        self.assertEqual(len(I.parse_hops("  1 10.0.0.1 1 msec\n  2 62.1.2", running=True)), 1)
        self.assertEqual(I.parse_hops("% Invalid input detected at '^' marker.\n"), [])


class TestEvaluate(unittest.TestCase):
    def test_default_route_is_presumed(self):
        e = one(NET)
        self.assertEqual((e["node"], e["status"], e["via"]), ("FW", "presumed", ["default_route"]))
        self.assertEqual(e["title"], "Presumed from the default route")
        b = I.build(NET)
        self.assertEqual((b["start"], b["start_default"]), ("CORE", True))

    def test_routing_table_wins_over_management_gateway(self):
        net = dict(NET, nodes=[sw("ACC", "10.0.0.11", gw="10.0.0.250"), sw("CORE", "10.0.0.2", ["10.1.0.1"], rib=["10.0.0.1"]),
                               dev("FW", "10.0.0.1"), dev("MGMT-FW", "10.0.0.250")])
        self.assertEqual(one(net)["node"], "FW")

    def test_trail_ends_at_switch_not_polled(self):
        b = I.build(dict(NET, nodes=NET["nodes"][:2] + [dev("X", "10.0.0.1", "switch")]))
        self.assertEqual((b["exits"], b["open"]), ([], ["X"]))

    def test_next_hop_unknown_and_loop(self):
        e = one(dict(NET, nodes=NET["nodes"][:2]))
        self.assertEqual(e["node"], "CORE")
        self.assertIn("10.0.0.1 is not in the plan", " ".join(e["text"]))
        loop = dict(NET, nodes=[sw("A", "10.0.0.1", gw="10.0.0.2"), sw("B", "10.0.0.2", gw="10.0.0.1")])
        self.assertEqual(I.build(loop)["exits"], [])

    def test_vip_is_the_active_router(self):
        a = sw("C1", "10.0.0.3", fhrp=[{"vip": "10.0.0.2", "state": "Standby"}])
        b = sw("C2", "10.0.0.4", fhrp=[{"vip": "10.0.0.2", "state": "Active"}])
        self.assertEqual(I.addr_map({"nodes": [a, b]})["10.0.0.2"], "C2")

    def test_firewall_answers(self):
        e = one(NET, {"trace": trace("ACC", "10.0.0.2", "10.0.0.1", "62.1.2.3")})
        self.assertEqual((e["node"], e["status"], e["via"]), ("FW", "confirmed", ["traceroute", "default_route"]))
        self.assertEqual(e["title"], "Confirmed by traceroute + default route")

    def test_firewall_silent_or_invisible(self):
        for hops in (["10.0.0.2", None, "62.1.2.3"], ["10.0.0.2", "62.1.2.3"], ["10.0.0.2", None, "100.64.0.1", "62.1.2.3"]):
            e = one(NET, {"trace": trace("ACC", *hops)})
            self.assertEqual((e["node"], e["status"]), ("FW", "confirmed"), hops)
            self.assertIn("did not show up", " ".join(e["text"]))

    def test_traceroute_only(self):
        net = dict(NET, nodes=[sw("CORE", "10.0.0.2"), dev("R", "10.0.0.9", "router")])
        e = one(net, {"trace": trace("CORE", "10.0.0.9", "62.1.2.3")})
        self.assertEqual((e["node"], e["via"], e["title"]), ("R", ["traceroute"], "Confirmed by traceroute"))

    def test_traceroute_goes_on_behind_the_default_exit(self):
        net = dict(NET, nodes=NET["nodes"] + [dev("WAN", "10.5.0.1", "router")])
        e = one(net, {"trace": trace("CORE", "10.0.0.1", "10.5.0.1", "62.1.2.3")})
        self.assertEqual((e["node"], e["status"]), ("WAN", "confirmed"))

    def test_no_public_answer_confirms_nothing(self):
        for hops in (["10.0.0.2", None, None], ["10.0.0.2", "10.0.0.1", "10.77.0.1", None], ["10.0.0.2", "100.64.0.1", None]):
            b = I.build(NET, {"trace": trace("ACC", *hops)})
            self.assertEqual([x["status"] for x in b["exits"]], ["presumed"])
            self.assertFalse(b["trace"]["reached"])
            self.assertIn("no public address", " ".join(b["exits"][0]["text"]))

    def test_second_exit_stays_presumed(self):
        net = dict(NET, nodes=NET["nodes"] + [sw("CORE2", "10.0.0.3", ["10.2.0.1"], gw="10.0.0.251"), dev("FW2", "10.0.0.251")])
        b = I.build(net, {"trace": trace("CORE", "10.0.0.1", "62.1.2.3")})
        self.assertEqual([(e["node"], e["status"]) for e in b["exits"]], [("FW", "confirmed"), ("FW2", "presumed")])

    def test_old_trace(self):
        e = one(dict(NET, generated="2026-12-14T10:00:00"), {"trace": trace("CORE", "10.0.0.1", "62.1.2.3")})
        self.assertIn("Measured before the last scan.", e["text"])
        b = I.build(NET, {"trace": trace("GONE", "62.1.2.3")})          # the start device is no longer in the plan
        self.assertEqual([x["status"] for x in b["exits"]], ["presumed"])


class TestByHand(unittest.TestCase):
    def test_changes(self):
        st = I.change({}, "move", "FW", "CORE")
        e = one(NET, st)
        self.assertEqual((e["node"], e["status"], e["title"]), ("CORE", "manual", "Set by you"))
        self.assertEqual(one(NET, I.change(st, "auto"))["status"], "presumed")
        self.assertEqual(I.build(NET, I.change({}, "remove", "FW"))["exits"], [])
        e = one(NET, I.change({}, "set", "FW"))
        self.assertEqual(e["via"], ["manual", "default_route"])
        st = I.change(st, "place", "CORE", pos={"x": 10.4, "y": -90})
        self.assertEqual(one(NET, st)["pos"], {"x": 10, "y": -90})
        for a, k in (("place", {"pos": {"x": "a", "y": 1}}), ("place", {}), ("move", {}), ("nonsense", {})):
            with self.assertRaises(ValueError):
                I.change({}, a, "FW", **k)

    def test_confirmed_exit_comes_back(self):
        st = I.change({}, "remove", "FW")
        self.assertEqual(one(NET, I.with_trace(st, trace("CORE", "10.0.0.1", "62.1.2.3"), NET))["status"], "confirmed")
        self.assertEqual(I.build(NET, I.with_trace(st, trace("CORE", None), NET))["exits"], [])


    def test_later_failure_keeps_the_confirmed_exit(self):
        st = I.with_trace({}, trace("CORE", "10.0.0.1", "62.1.2.3"), NET)
        st = I.with_trace(st, trace("ACC", "10.0.0.2", None, at="2026-12-13T11:00:00"), NET)
        b = I.build(NET, st)
        self.assertEqual((b["exits"][0]["status"], b["trace"]["from"], b["trace"]["reached"]), ("confirmed", "ACC", False))
        self.assertIn("later traceroute from ACC", " ".join(b["exits"][0]["text"]))


    def test_own_choice_wins_over_a_new_measurement(self):
        st = I.with_trace(I.change({}, "move", "FW", "CORE"), trace("CORE", "10.0.0.1", "62.1.2.3"), NET)
        self.assertEqual([(e["node"], e["status"]) for e in I.build(NET, st)["exits"]], [("CORE", "manual")])
        self.assertEqual(one(NET, I.change(st, "auto"))["status"], "confirmed")

    def test_damaged_file(self):
        for bad in ([], {"trace": [1]}, {"trace": {"from": "CORE", "hops": [1]}}, {"trace": {"from": "CORE", "hops": [{"n": 1}]}},
                    {"manual": 5}, {"removed": [{}]}, {"pos": {"FW": 3}}, {"good": "x", "pos": 1}):
            self.assertEqual(one(NET, bad)["status"], "presumed", bad)


class TestNotConfirmed(unittest.TestCase):
    """Cases in which a traceroute does not prove the exit."""

    def test_two_silent_firewalls(self):
        net = dict(NET, nodes=[sw("CORE", "10.0.0.2", ["10.1.0.1"], rib=["10.0.0.1", "10.0.0.9"]), dev("FW1", "10.0.0.1"),
                               dev("FW2", "10.0.0.9")])
        b = I.build(net, I.with_trace({}, trace("CORE", None, "62.1.2.3"), net))
        self.assertEqual([(e["node"], e["status"]) for e in b["exits"]], [("FW1", "presumed"), ("FW2", "presumed")])
        self.assertEqual((b["trace"]["node"], b["trace"]["either"]), (None, ["FW1", "FW2"]))
        self.assertIn("one of these devices", " ".join(b["exits"][0]["text"]))
        b = I.build(net, I.with_trace({}, trace("CORE", "10.0.0.9", "62.1.2.3"), net))          # one of them answers
        self.assertEqual([(e["node"], e["status"]) for e in b["exits"]], [("FW2", "confirmed")])

    def test_default_route_changed_since(self):
        new = dict(NET, generated="2026-12-20T10:00:00", nodes=[NET["nodes"][0], sw("CORE", "10.0.0.2", ["10.1.0.1"], gw="10.0.0.9"),
                                                              dev("FW", "10.0.0.1"), dev("NEW", "10.0.0.9")])
        for hops in ([None, "62.1.2.3"], ["10.0.0.1", "62.1.2.3"]):
            st = I.with_trace({}, trace("CORE", *hops), NET)
            self.assertEqual(one(NET, st)["status"], "confirmed")
            b = I.build(new, st)
            self.assertEqual([(e["node"], e["status"]) for e in b["exits"]], [("NEW", "presumed")], hops)
            self.assertIn("has changed since", " ".join(b["exits"][0]["text"]))
            self.assertIn("then: FW", " ".join(b["exits"][0]["text"]))
            self.assertTrue(b["trace"]["changed"])
            self.assertEqual(one(new, I.with_trace(st, trace("CORE", "10.0.0.9", "62.1.2.3"), new))["status"], "confirmed")

    def test_own_public_network(self):
        core = sw("CORE", "10.0.0.2", ["141.1.1.1"], gw="141.1.1.2", interfaces_prefix={"Vlan1": "141.1.1.0/24"})
        net = dict(NET, scope=["141.1.8.0/22"], nodes=[core, dev("DIST", "141.1.1.2", "router")])
        b = I.build(net, I.with_trace({}, trace("CORE", "141.1.1.2", "141.1.9.9", None), net))
        self.assertEqual(([x["status"] for x in b["exits"]], b["trace"]["reached"]), (["presumed"], False))
        self.assertEqual([h["kind"] for h in b["trace"]["hops"]], ["plan", "own", "none"])
        b = I.build(net, I.with_trace({}, trace("CORE", "141.1.1.2", "141.1.9.9", "62.1.2.3"), net))
        self.assertTrue(b["trace"]["reached"])
        self.assertEqual(I.own_public(NET), [])


class FakeConn:
    def __init__(self, parts):
        self.parts, self.sent = list(parts), []

    def clear_buffer(self):
        pass

    def write_channel(self, t):
        self.sent.append(t)

    def read_channel(self):
        return self.parts.pop(0) if self.parts else ""


class TestStream(unittest.TestCase):
    def sess(self, *parts):
        s = SSHSession("10.0.0.2", "u", "p")
        s.conn, s.expect = FakeConn(parts), None
        return s

    def test_until_prompt(self):
        s = self.sess("CORE#tracer", "oute 8.8.8.8\r\n  1 10.0.", "0.1 1 msec\r\n", "", "CORE#")
        self.assertEqual("".join(s.stream("traceroute 8.8.8.8", 5)), "  1 10.0.0.1 1 msec\r\nCORE#")
        self.assertFalse(s.broken)
        self.assertEqual(s.conn.sent, ["traceroute 8.8.8.8\n"])

    def test_stop_and_deadline(self):
        s = self.sess("CORE#traceroute 8.8.8.8\r\n", "  1 62.1.2.3 1 msec\r\n", "  2 ")
        out = []
        for p in s.stream("traceroute 8.8.8.8", 5, lambda: bool(out)):
            out.append(p)
        self.assertEqual((len(out), s.conn.sent[-1], s.broken), (1, "\x1e", True))
        s = self.sess("CORE#traceroute 8.8.8.8\r\n")
        t = time.time()
        list(s.stream("traceroute 8.8.8.8", 0.3))
        self.assertLess(time.time() - t, 2)
        self.assertEqual(s.conn.sent[-1], "\x1e")


class FakeDisc:
    def __init__(self, out):
        self.out, self.cmds, self.closed = out, [], False

    def session(self, ip, host=None):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def close(self):
        self.closed = True

    def stream(self, cmd, seconds, stop=lambda: False):
        self.cmds.append(cmd)
        for x in self.out[min(len(self.cmds), len(self.out)) - 1].splitlines(True):
            yield x
            if stop():
                return


class TestJobs(unittest.TestCase):
    def run_job(self, *out):
        d, saved, done = FakeDisc(out), [], []
        j = I.Jobs().start(d, NET["nodes"][1], "8.8.8.8", NET, saved.append, lambda: done.append(1))
        for _ in range(200):
            if j["state"] in ("done", "error", "stopped"):
                break
            time.sleep(0.02)
        self.assertTrue(d.closed and done)
        return d, I.Jobs.status(j), saved

    def test_stops_at_first_public_address(self):
        d, st, saved = self.run_job("x\n  1 10.0.0.1 1 msec\n  2 62.1.2.3 2 msec\n  3 8.8.8.8 3 msec\n")
        self.assertEqual((st["state"], [h["kind"] for h in st["hops"]]), ("done", ["plan", "public"]))
        self.assertEqual(saved[0]["hops"][1]["ips"], ["62.1.2.3"])
        json.dumps(st), json.dumps(saved)

    def test_options_rejected(self):
        d, st, _ = self.run_job("     ^\n% Invalid input detected at '^' marker.\n", "  1 10.0.0.1 1 msec\n  2 62.1.2.3 2 msec\n")
        self.assertEqual((d.cmds[1], st["state"]), ("traceroute 8.8.8.8", "done"))

    def test_not_allowed(self):
        _, st, saved = self.run_job("% Authorization failed.\n")
        self.assertEqual((st["state"], saved), ("error", []))
        self.assertIn("not allowed", st["error"])


class TestServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.delay, DemoSession.STREAM_DELAY = DemoSession.STREAM_DELAY, 0.01
        with open(os.path.join(self.tmp, "inventory.yaml"), "w", encoding="utf-8") as f:
            f.write("seeds:\n  - 10.0.0.2\nscope:\n  - 10.0.0.0/16\n")
        self.st = Store(os.path.join(self.tmp, "data"), os.path.join(self.tmp, "inventory.yaml"))
        net = dict(NET, nodes=[dict(NET["nodes"][1], id="CORE-SW1", hostname="CORE-SW1"), NET["nodes"][2]], links=[
            {"id": "l0", "a": "CORE-SW1", "a_if": "Gi1/0/1", "b": "FW", "b_if": "?", "members": [["Gi1/0/1", "?"]], "warnings": []}])
        self.topo = net
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.st, demo_dir=os.path.join(ROOT, "demo")))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.st.full = lambda: dict(self.topo, internet=I.build(self.topo, self.st.internet()))

    def tearDown(self):
        DemoSession.STREAM_DELAY = self.delay
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, path, body=None):
        r = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}",
                                   data=None if body is None else json.dumps(body).encode(),
                                   headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=20) as a:
                return a.status, json.load(a)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def wait(self, job):
        for _ in range(300):
            st = self.call(f"/api/internet/status?job={job}")[1]
            if st["state"] not in ("login", "running"):
                return st
            time.sleep(0.03)
        self.fail("not finished")

    def test_find_and_change(self):
        for bad in ({"target": "10.0.0.1", "from": "CORE-SW1"}, {"target": "8.8.8.8", "from": "FW"}, {"target": "8.8.8.8", "from": "x"}):
            self.assertEqual(self.call("/api/internet/find", bad)[0], 400, bad)
        code, j = self.call("/api/internet/find", {"target": "9.9.9.9", "from": "CORE-SW1"})
        self.assertEqual(code, 200)
        self.assertEqual(self.wait(j["job"])["state"], "done")
        e = self.st.full()["internet"]["exits"][0]
        self.assertEqual((e["node"], e["status"]), ("FW", "confirmed"))
        self.assertTrue(os.path.exists(self.st.internet_path))
        self.assertIn("internet.json", self.st._data_entries())           # archived with the map
        code, j = self.call("/api/internet", {"action": "remove", "node": "FW"})
        self.assertEqual((code, j["internet"]["exits"], j["internet"]["changed"]), (200, [], True))
        self.assertEqual(self.call("/api/internet", {"action": "set", "node": "nope"})[0], 400)
        self.assertEqual(self.call("/api/internet", {"action": "auto"})[0], 200)

    def test_one_at_a_time_and_stop(self):
        DemoSession.STREAM_DELAY = 0.2
        j = self.call("/api/internet/find", {"from": "CORE-SW1"})[1]
        self.assertEqual(self.call("/api/internet/find", {"from": "CORE-SW1"})[0], 409)
        self.call("/api/internet/stop", {"job": j["job"]})
        self.assertEqual(self.wait(j["job"])["state"], "stopped")
        self.assertEqual(self.st.internet(), {})                          # nothing saved after Stop
        self.assertEqual(self.call("/api/internet/find", {"from": "CORE-SW1"})[0], 200)


class TestFirewall(unittest.TestCase):
    """The exit is the router of the provider, the internet firewall is on the way to it."""
    def net(self, gw="10.0.0.9", fw="firewall"):
        return {"generated": "2026-12-12T10:00:00", "links": [],
                "nodes": [sw("CORE", "10.0.0.2", ["10.1.0.1"], gw=gw), dev("FW", "10.0.0.1", fw), dev("RTR", "10.0.0.9", "router")]}

    def fw(self, topo, state=None):
        return [(e["node"], e["status"]) for e in I.build(topo, state)["firewalls"]]

    def test_exit_is_the_firewall(self):
        self.assertEqual(self.fw(NET), [("FW", "presumed")])
        self.assertEqual(self.fw(NET, {"trace": trace("CORE", "10.0.0.1", "62.1.2.3")}), [("FW", "confirmed")])
        self.assertEqual(self.fw(NET, {"removed": ["FW"]}), [], "no cloud: no frame")

    def test_firewall_answers_before_the_router(self):
        t = self.net(gw="10.0.0.1")
        b = I.build(t, {"trace": trace("CORE", "10.0.0.1", "10.0.0.9", "62.1.2.3")})
        self.assertEqual([(e["node"], e["status"]) for e in b["exits"]], [("RTR", "confirmed")])
        self.assertEqual([(e["node"], e["status"]) for e in b["firewalls"]], [("FW", "confirmed")])
        self.assertIn("on the way to RTR", b["firewalls"][0]["text"][0])

    def test_silent_firewall_is_presumed(self):
        t = self.net(gw="10.0.0.1")
        b = I.build(t, {"trace": trace("CORE", None, "10.0.0.9", "62.1.2.3")})
        self.assertEqual([e["node"] for e in b["exits"]], ["RTR"])
        self.assertEqual([(e["node"], e["status"]) for e in b["firewalls"]], [("FW", "presumed")])

    def test_exit_moved_by_hand(self):
        self.assertEqual(self.fw(self.net(gw="10.0.0.1"), {"manual": ["RTR"], "removed": ["FW"]}), [("FW", "presumed")])

    def test_confirmed_firewall_stays_confirmed_when_the_cloud_is_moved(self):
        st = {"trace": trace("CORE", "10.0.0.1", "62.1.2.3"), "manual": ["RTR"], "removed": ["FW"]}
        self.assertEqual(self.fw(self.net(gw="10.0.0.1"), st), [("FW", "confirmed")])

    def test_not_on_the_way(self):
        self.assertEqual(self.fw(self.net(), {"trace": trace("CORE", "10.0.0.9", "62.1.2.3")}), [])

    def test_by_hand(self):
        t, st = self.net(), {"trace": trace("CORE", "10.0.0.9", "62.1.2.3")}
        st = I.change(st, "fw_set", "FW")
        self.assertEqual(self.fw(t, st), [("FW", "manual")])
        self.assertTrue(I.build(t, st)["changed"])
        self.assertEqual([e["node"] for e in I.build(t, st)["exits"]], ["RTR"], "the cloud stays where it is")
        self.assertEqual(self.fw(t, I.change(st, "fw_set", "CORE")), [("CORE", "manual"), ("FW", "manual")])
        self.assertEqual(self.fw(t, I.change(st, "fw_only", "CORE")), [("CORE", "manual")])
        self.assertEqual(self.fw(t, I.change(st, "fw_remove", "FW")), [])
        self.assertEqual(self.fw(t, I.change(st, "auto")), [])
        self.assertEqual(self.fw(t, dict(st, fw_manual=["GONE", 5])), [])
        self.assertEqual(self.fw(NET, I.change({}, "fw_remove", "FW")), [])


class TestDrawio(unittest.TestCase):
    def test_cloud_in_export(self):
        """Command line export: a cloud per exit, docked to its device; left out if the device is left out."""
        import xml.etree.ElementTree as ET
        from switchtopo import export_drawio
        full = {"nodes": [dict(n) for n in NET["nodes"]], "links": [], "generated": "", "source": "",
                "positions": {n["id"]: {"x": 100 * i, "y": 300} for i, n in enumerate(NET["nodes"])},
                "analysis": {"stp": {"groups": [], "mode": "", "warnings": []}, "vtp": {"nodes": {}, "warnings": []}}}
        for state, text, dashed in (({}, "presumed", True), ({"manual": ["FW"], "pos": {"FW": {"x": 50, "y": -200}}}, "set by you", False)):
            full["internet"] = I.build(NET, state)
            topo = ET.fromstring(export_drawio.build(full)).find("diagram")
            objs = {o.get("id"): o for o in topo.iter("object")}
            cloud = objs["topo-inet0"]
            self.assertIn(text, cloud.get("label"))
            self.assertIn("shape=cloud", cloud.find("mxCell").get("style"))
            self.assertEqual("dashed=1" in cloud.find("mxCell").get("style"), dashed)
            e = next(c for c in topo.iter("mxCell") if c.get("source") == "topo-inet0")
            self.assertIn("FW", objs[e.get("target")].get("label"))
            self.assertIn("Internet firewall" + ("?" if dashed else ""), ET.tostring(topo, encoding="unicode"))
        g = cloud.find("mxCell/mxGeometry")
        self.assertEqual((g.get("x"), g.get("y")), ("250", "100"))
        full["nodes"][2]["type"] = "unknown"
        self.assertNotIn("shape=cloud", export_drawio.build(full))


if __name__ == "__main__":
    unittest.main()
