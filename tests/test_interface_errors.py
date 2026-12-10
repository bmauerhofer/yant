"""Interface errors: growth since the last scan counts, ports that are down only get notes, CRC always on up ports."""
import unittest

from switchtopo.analysis import analyze_errors


def topo(stats, uplink=("Gi1/0/49",)):
    nodes = [{"id": "SW1", "type": "switch", "managed": True, "ifstats": stats},
             {"id": "SW2", "type": "switch", "managed": True}, {"id": "PC", "type": "unknown"}]
    links = [{"id": f"L{i}", "a": "SW1", "a_if": p, "b": "SW2", "b_if": "Gi1/0/1", "members": []}
             for i, p in enumerate(uplink)]
    links.append({"id": "LPC", "a": "SW1", "a_if": "Gi1/0/2", "b": "PC", "b_if": "?", "members": []})
    return {"nodes": nodes, "links": links}


def port(status="up", pin=10_000_000, pout=10_000_000, **c):
    return dict({"status": status, "packets_in": pin, "packets_out": pout}, **c)


def level(stats, prev=None, cfg=None, ifn=None):
    rows = analyze_errors(topo(stats), prev, cfg)["interfaces"]
    r = next(r for r in rows if r["interface"] == (ifn or next(iter(stats))))
    return r["level"]


class Crc(unittest.TestCase):
    def test_any_crc_on_an_up_port(self):
        self.assertEqual(level({"Gi1/0/2": port(crc=1)}), "warn")
        self.assertEqual(level({"Gi1/0/2": port(crc=200)}), "crit")           # 20 ppm

    def test_down_port_only_a_note(self):
        self.assertEqual(level({"Gi1/0/2": port("down", crc=500)}), "ok")
        self.assertEqual(level({"Gi1/0/2": port("administratively down", crc=500)}), "ok")

    def test_growing(self):
        prev = {"SW1": {"Gi1/0/2": {"crc": 1, "packets_in": 5_000_000}}}
        self.assertEqual(level({"Gi1/0/2": port(crc=5)}, prev), "warn")
        self.assertEqual(level({"Gi1/0/2": port(crc=20)}, prev), "crit")


class OutputDrops(unittest.TestCase):
    def test_total_counters_without_a_previous_scan(self):
        self.assertEqual(level({"Gi1/0/2": port(output_drops=300_000)}), "ok")       # 3 % on an end device port
        self.assertEqual(level({"Gi1/0/49": port(output_drops=300_000)}), "warn")    # 3 % on an uplink
        self.assertEqual(level({"Gi1/0/49": port(output_drops=5_000)}), "ok")        # 0.05 %

    def test_growth_since_the_last_scan(self):
        prev = {"SW1": {"Gi1/0/2": {"output_drops": 0, "packets_out": 9_900_000},
                        "Gi1/0/49": {"output_drops": 0, "packets_out": 9_900_000}}}
        # 100 000 packets sent since then
        self.assertEqual(level({"Gi1/0/2": port(output_drops=1_500)}, prev), "ok")      # 1.5 % edge
        self.assertEqual(level({"Gi1/0/2": port(output_drops=3_000)}, prev), "warn")    # 3 % edge
        self.assertEqual(level({"Gi1/0/2": port(output_drops=12_000)}, prev), "crit")   # 12 % edge
        self.assertEqual(level({"Gi1/0/49": port(output_drops=500)}, prev), "ok")       # below 1000 drops
        self.assertEqual(level({"Gi1/0/49": port(output_drops=1_000)}, prev), "crit")   # 1 % uplink
        self.assertEqual(level({"Gi1/0/49": port(output_drops=1_000)}, prev,
                               {"drop_pct_crit_uplink": 5}), "warn")

    def test_down_port(self):
        self.assertEqual(level({"Gi1/0/49": port("down", output_drops=900_000)}), "ok")


class Other(unittest.TestCase):
    def test_resets_only_growth_on_uplinks(self):
        self.assertEqual(level({"Gi1/0/2": port(resets=50, crc=0, output_errors=0, runts=0, input_drops=0)}), "ok")
        prev = {"SW1": {"Gi1/0/49": {"resets": 40, "packets_in": 1, "packets_out": 1}}}
        self.assertEqual(level({"Gi1/0/49": port(resets=50)}, prev), "warn")

    def test_input_errors_by_share(self):
        self.assertEqual(level({"Gi1/0/2": port(input_errors=50)}), "ok")          # 5 ppm
        self.assertEqual(level({"Gi1/0/2": port(input_errors=5_000)}), "warn")     # 500 ppm

    def test_old_setting_is_still_read(self):
        self.assertEqual(level({"Gi1/0/49": port(output_drops=60_000)}, {"SW1": {"Gi1/0/49": {
            "output_drops": 0, "packets_out": 0}}}, {"drop_pct_warn": 0.5}), "warn")


if __name__ == "__main__":
    unittest.main()
