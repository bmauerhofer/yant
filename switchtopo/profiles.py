"""Scan profiles: the settings of the scan dialog under a name – 'scan_profiles:' in inventory.yaml.
Never a password: only the fields below are stored, whatever a request contains."""
import datetime

NAME_MAX = 60
MAX_PROFILES = 100
LISTS = ("seeds", "scope", "targets", "skip_hosts")
TEXTS = ("username", "wlc", "jump_host", "jump_user", "max_hops")
FLAGS = ("target_neighbors", "read_routing")


def _list(v):
    items = v if isinstance(v, (list, tuple)) else str(v or "").replace(";", ",").replace("\n", ",").split(",")
    return [str(x).strip()[:255] for x in items if str(x).strip()][:5000]


def clean(s):
    """Settings of a request or of inventory.yaml -> only known fields, in one form."""
    s = s if isinstance(s, dict) else {}
    out = {"scan_mode": "ips" if s.get("scan_mode") == "ips" else "cdp"}
    for k in LISTS:
        out[k] = _list(s.get(k))
    for k in TEXTS:
        out[k] = "" if s.get(k) is None else str(s[k]).strip()[:255]
    for k in FLAGS:
        out[k] = s.get(k) is True
    try:
        out["workers"] = max(1, min(128, int(s.get("workers"))))
    except (TypeError, ValueError):
        out["workers"] = 8
    lp = str(s.get("login_protection") or "").lower()
    out["login_protection"] = lp if lp in ("strict", "normal", "off") else "normal"
    return out


def _raw(inv):
    p = (inv or {}).get("scan_profiles")
    return {str(k): v for k, v in p.items() if isinstance(v, dict)} if isinstance(p, dict) else {}


def listing(inv):
    """[{"name", "used", "settings"}], by name"""
    return [{"name": k, "used": str(v["used"]) if v.get("used") else None, "settings": clean(v)}
            for k, v in sorted(_raw(inv).items(), key=lambda kv: kv[0].lower())]


def _name(v):
    n = " ".join(str(v or "").split())
    if not n:
        raise ValueError("Enter a name for the profile.")
    if len(n) > NAME_MAX:
        raise ValueError(f"The profile name is too long (at most {NAME_MAX} characters).")
    return n


def find(inv, name):
    return next((k for k in _raw(inv) if k.lower() == str(name or "").strip().lower()), None)


def change(inv, action, name, settings=None, new_name=None):
    """A copy of the settings 'inv' with the change. action: create, update, rename, delete."""
    inv = dict(inv)
    ps = _raw(inv)
    key = find(inv, name)
    if action == "create":
        name = _name(name)
        if key:
            raise ValueError(f"There is already a profile “{key}”.")
        if len(ps) >= MAX_PROFILES:
            raise ValueError(f"At most {MAX_PROFILES} profiles.")
        ps[name] = clean(settings)
    elif action not in ("update", "rename", "delete"):
        raise ValueError("Unknown action.")
    elif not key:
        raise ValueError("This profile does not exist any more.")
    elif action == "update":
        ps[key] = dict(clean(settings), **({"used": ps[key]["used"]} if ps[key].get("used") else {}))
    elif action == "rename":
        new = _name(new_name)
        other = find(inv, new)
        if other and other != key:
            raise ValueError(f"There is already a profile “{other}”.")
        ps = {new if k == key else k: v for k, v in ps.items()}
        if inv.get("scan_profile") == key:
            inv["scan_profile"] = new
    else:
        ps.pop(key)
        if inv.get("scan_profile") == key:
            inv.pop("scan_profile")
    if ps:
        inv["scan_profiles"] = ps
    else:
        inv.pop("scan_profiles", None)
    return inv


def used(inv, name):
    """A scan was started with this profile (None or unknown: without a profile)."""
    inv = dict(inv)
    key = find(inv, name) if name else None
    if not key:
        inv.pop("scan_profile", None)
        return inv
    ps = _raw(inv)
    ps[key] = dict(ps[key], used=datetime.datetime.now().isoformat(timespec="minutes"))
    inv["scan_profiles"], inv["scan_profile"] = ps, key
    return inv
