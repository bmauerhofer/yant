"""Normalization of Cisco interface names (Gi1/0/1 <-> GigabitEthernet1/0/1)."""
import functools
import re

# Order matters: longer prefixes first
_LONG = [
    ("HundredGigabitEthernet", "Hu"),
    ("HundredGigE", "Hu"),
    ("FortyGigabitEthernet", "Fo"),
    ("TwentyFiveGigE", "Twe"),
    ("TwoGigabitEthernet", "Tw"),
    ("FiveGigabitEthernet", "Fi"),
    ("TenGigabitEthernet", "Te"),
    ("GigabitEthernet", "Gi"),
    ("FastEthernet", "Fa"),
    ("Port-channel", "Po"),
    ("Ethernet", "Eth"),
    ("Vlan", "Vl"),
    ("Loopback", "Lo"),
    ("Tunnel", "Tu"),
    ("AppGigabitEthernet", "Ap"),
]

# short form -> long form (several spellings allowed)
_SHORT = {
    "hu": "HundredGigE", "hundredgige": "HundredGigE",
    "fo": "FortyGigabitEthernet",
    "twe": "TwentyFiveGigE",
    "tw": "TwoGigabitEthernet",
    "fi": "FiveGigabitEthernet",
    "te": "TenGigabitEthernet", "ten": "TenGigabitEthernet",
    "gi": "GigabitEthernet", "gig": "GigabitEthernet", "ge": "GigabitEthernet",
    "fa": "FastEthernet",
    "po": "Port-channel",
    "eth": "Ethernet", "et": "Ethernet",
    "vl": "Vlan",
    "lo": "Loopback",
    "tu": "Tunnel",
    "ap": "AppGigabitEthernet",
}

_RE = re.compile(r"^([A-Za-z\-]+)\s*([\d/\.:]+)$")


@functools.lru_cache(maxsize=65536)
def normalize(name: str) -> str:
    """Returns the long form of an interface name."""
    if not name:
        return name
    name = name.strip()
    m = _RE.match(name)
    if not m:
        return name
    prefix, num = m.group(1), m.group(2)
    for long_, _ in _LONG:
        if prefix.lower() == long_.lower():
            return long_ + num
    long_ = _SHORT.get(prefix.lower())
    if long_:
        return long_ + num
    # Unknown prefix: look up by unique beginning
    for long_, _ in _LONG:
        if long_.lower().startswith(prefix.lower()):
            return long_ + num
    return name


@functools.lru_cache(maxsize=65536)
def short(name: str) -> str:
    """Short form for display: TenGigabitEthernet1/0/1 -> Te1/0/1."""
    if not name:
        return name
    n = normalize(name)
    for long_, s in _LONG:
        if n.startswith(long_):
            return s + n[len(long_):]
    return n
