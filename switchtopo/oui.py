"""Vendor detection via the OUI (first 3 bytes of the MAC address).

Only a small list is built in. For complete detection, place the official IEEE list
as data/oui.csv (https://standards-oui.ieee.org/oui/oui.csv); it is loaded
automatically. Custom entries: data/oui_custom.csv  (OUI;vendor)
"""
import csv
import os
import re

BUILTIN = {
    "00090f": "Fortinet",
    "704ca5": "Fortinet",
    "001b17": "Palo Alto Networks",
    "000585": "Juniper Networks",
    "2c6bf5": "Juniper Networks",
    "4c5e0c": "MikroTik",
    "e48d8c": "MikroTik",
}

FIREWALL_VENDORS = re.compile(r"fortinet|palo alto|check ?point|sonicwall|sophos|watchguard|barracuda|"
                              r"stormshield|forcepoint|hillstone", re.I)
FIREWALL_DESCR = re.compile(r"fortigate|fortios|pan-os|palo alto|adaptive security|asa\b|firepower|ftd|"
                            r"check ?point|gaia|sonicwall|sophos|srx", re.I)

_cache = None


def _load(data_dir):
    table = dict(BUILTIN)
    p = os.path.join(data_dir, "oui.csv")
    if os.path.exists(p):
        with open(p, encoding="utf-8", errors="ignore") as f:
            for row in csv.reader(f):
                # IEEE-Format: Registry,Assignment,Organization Name,Organization Address
                if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1] or ""):
                    table[row[1].lower()] = row[2].strip()
    p = os.path.join(data_dir, "oui_custom.csv")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            for line in f:
                if ";" in line and not line.startswith("#"):
                    o, v = line.split(";", 1)
                    table[re.sub(r"[^0-9a-fA-F]", "", o).lower()[:6]] = v.strip()
    return table


def vendor(mac: str, data_dir="data"):
    global _cache
    if _cache is None:
        _cache = _load(data_dir or "data")
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()[:6]
    return _cache.get(h)


def is_firewall_vendor(v: str) -> bool:
    return bool(v and FIREWALL_VENDORS.search(v))
