"""Scan scope: networks, address ranges, single addresses and exclusions.

Accepted entries (separated by comma, semicolon, blank or line break):

    198.51.100.0/24                   network
    198.51.100.1-35                   range in the last octet
    198.51.100.1-198.51.100.35        range with two full addresses
    198.51.100.32                     single address
    !198.51.100.200-254               exclusion (any of the forms above with a leading '!')

Only exclusions -> everything except them. No entries -> everything.
"""
import ipaddress
import re
from functools import lru_cache

_SEP = re.compile(r"[,;\s]+")


def split(value):
    """Input text or list -> list of entries (blanks and separators removed, '! x' -> '!x')."""
    if isinstance(value, (list, tuple)):
        value = ",".join(str(v) for v in value)
    value = re.sub(r"!\s+", "!", str(value or ""))
    value = re.sub(r"\s*-\s*", "-", value)
    return [x for x in _SEP.split(value) if x]


def _range(entry):
    """One entry (without '!') -> (first, last) as ip_address objects. Raises ValueError."""
    e = entry.strip()
    if "-" in e:
        a, b = e.split("-", 1)
        first = ipaddress.ip_address(a)
        if re.fullmatch(r"\d{1,3}", b):          # 198.51.100.1-35
            if first.version != 4:
                raise ValueError(e)
            last_octet = int(b)
            if last_octet > 255:
                raise ValueError(e)
            last = ipaddress.ip_address(".".join(a.split(".")[:3] + [str(last_octet)]))
        else:
            last = ipaddress.ip_address(b)
        if last.version != first.version or last < first:
            raise ValueError(e)
        return first, last
    if "/" in e:
        n = ipaddress.ip_network(e, strict=False)
        return n[0], n[-1]
    a = ipaddress.ip_address(e)
    return a, a


def validate(entries):
    """Check all entries, return them normalised (list). ValueError with a readable message."""
    out = []
    for raw in entries:
        e = raw.strip()
        neg = e.startswith("!")
        body = e[1:].strip() if neg else e
        try:
            _range(body)
        except ValueError:
            raise ValueError(f"Invalid entry in scope: {raw} – allowed are 198.51.100.0/24, 198.51.100.1-35, "
                             "198.51.100.1-198.51.100.35, 198.51.100.32 and exclusions with a leading '!'") from None
        out.append(("!" if neg else "") + body)
    return out


@lru_cache(maxsize=64)
def _compile(entries):
    inc, exc = [], []
    for e in entries:
        neg = e.startswith("!")
        try:
            r = _range(e[1:] if neg else e)
        except ValueError:
            continue            # invalid entries were rejected in the dialog; old files: ignore
        (exc if neg else inc).append(r)
    return tuple(inc), tuple(exc)


def contains(ip, entries):
    """Is the address inside the scope? Empty scope = everything."""
    if not entries:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    inc, exc = _compile(tuple(split(entries)))
    if any(f.version == a.version and f <= a <= l for f, l in exc):
        return False
    if not inc:
        return True
    return any(f.version == a.version and f <= a <= l for f, l in inc)


def describe(entries):
    """Short text for logs: number of addresses included."""
    inc, exc = _compile(tuple(split(entries)))
    n = sum(int(l) - int(f) + 1 for f, l in inc)
    return f"{n} address(es)" + (f", {len(exc)} exclusion(s)" if exc else "") if inc else \
        ("everything" + (f" except {len(exc)} exclusion(s)" if exc else ""))


MAX_TARGETS = 4096


def expand(entries, limit=MAX_TARGETS):
    """Entries of an IP list -> addresses in input order, exclusions removed, without duplicates.
    For a network the network and broadcast address are left out (/31 and /32: all). ValueError above 'limit'."""
    out, seen = [], set()
    inc = []
    for e in split(entries):
        if e.startswith("!"):
            continue
        if "/" in e:
            n = ipaddress.ip_network(e, strict=False)
            hosts = list(n.hosts()) if n.num_addresses > 2 else list(n)
            if len(hosts) > limit:
                raise ValueError(f"{e}: {len(hosts)} addresses – at most {limit} per scan")
            inc.append(hosts)
        else:
            f, l = _range(e)
            if int(l) - int(f) + 1 > limit:
                raise ValueError(f"{e}: too many addresses – at most {limit} per scan")
            inc.append([ipaddress.ip_address(i) for i in range(int(f), int(l) + 1)])
    exc = [x for x in split(entries) if x.startswith("!")]
    for group in inc:
        for a in group:
            s = str(a)
            if s in seen or (exc and not contains(s, exc)):
                continue
            seen.add(s)
            out.append(s)
            if len(out) > limit:
                raise ValueError(f"more than {limit} addresses – please split the scan")
    return out
