"""Hardware health of a polled device: power supplies, fans, temperature, memory and crash files.

Read with a few short commands per device (IOS / IOS-XE: 'show environment all', 'show processes memory | include
Processor Pool', 'dir crashinfo:'; NX-OS: 'show environment', 'show cores', memory from 'show system resources').
Outputs differ a lot between platforms: the parser reads the usual line forms and tables and leaves out what it does
not recognise. A value that is not reported is None – shown as "not reported", never as an error."""
import re
from datetime import datetime, timedelta

ENV_IOS = "show environment all"
ENV_IOS_OLD = "show environment"
MEM_IOS = "show processes memory | include Processor Pool"
CRASH_IOS = "dir crashinfo:"
CRASH_IOS_OLD = "dir flash: | include crashinfo"
ENV_NXOS = "show environment"
CRASH_NXOS = "show cores"

MEM_WARN, MEM_CRIT = 85, 95
CRASH_RECENT_DAYS = 30


def _err(text):
    t = (text or "").strip()
    return not t or t.startswith("%") or "Invalid input" in t or "Incomplete command" in t or "No such file" in t


# ---------------------------------------------------------------- states
_ABSENT = re.compile(r"not\s*present|absent|not\s*installed|^n\.?a\.?$|^empty$|^-+$|not\s*available", re.I)
_WARN = re.compile(r"yellow|minor|warning|\bwarm\b", re.I)
_FAIL = re.compile(r"not\s*ok|fail|faulty|\bbad\b|\bred\b|major|critical|shut\s*down|no\s*input|fault|not\s*responding"
                   r"|powered.?(?:off|d(?:ow)?n)|\boff\b|alarm|\bdown\b|error", re.I)
_OK = re.compile(r"\bok\b|good|normal|green|active|\bon\b|powered|standby|ready|online|redundant", re.I)


def state(text):
    """Status text -> ok | warn | fail | absent | None (not recognised)."""
    s = str(text or "").strip()
    if not s:
        return None
    if _ABSENT.search(s):
        return "absent"
    if _WARN.search(s):
        return "warn"
    if _FAIL.search(s):
        return "fail"
    if _OK.search(s):
        return "ok"
    return None


def _cols(line):
    return [c for c in re.split(r"\s{2,}", line.strip()) if c]


def _num(x):
    m = re.search(r"-?\d+(?:\.\d+)?", str(x or ""))
    return float(m.group(0)) if m else None


# ---------------------------------------------------------------- show environment
def parse_environment(text):
    """'show environment (all)' of IOS, IOS-XE and NX-OS -> {psu, fans, temps} or None if nothing was recognised.
    psu / fans: [{id, status, state}]; temps: [{id, value, warn, crit, state}] (°C, thresholds may be None)."""
    if _err(text):
        return None
    psu, fans, temps = [], [], []
    seen = set()
    sw = None              # current stack member ('Switch 2 ...')
    cur_t = None           # temperature block of 'Temperature Value: …' lines
    lines = text.splitlines()
    i = 0

    def add(lst, kind, ident, status):
        st = state(status)
        if st is None:
            return
        key = (kind, ident)
        if key in seen:
            return
        seen.add(key)
        lst.append({"id": ident, "status": status.strip(), "state": st})

    while i < len(lines):
        raw = lines[i]
        line = raw.strip()
        i += 1
        if not line:
            cur_t = None
            continue
        m = re.match(r"^Switch\s+(\d+)\b", line, re.I)
        if m:
            sw = m.group(1)
        pre = f"Sw{sw} " if sw else ""
        # ---- table headers: rows follow until an empty line
        hc = _cols(line)
        hl = [c.lower() for c in hc]
        sidx = next((k for k, c in enumerate(hl) if c in ("status", "state")), None)
        kind = None
        if sidx is not None and len(hc) >= 3 and not any("rps" in c for c in hl):   # not the RPS table
            first = hl[0]
            if first == "switch" and "fan" in hl:      # IOS-XE 17: Switch FAN Speed State Airflow direction
                kind = "swfan"
            elif first in ("sw", "supply", "ps", "power supply", "psu") or ("pid" in hl and "watts" in hl):
                kind = "psu"
            elif first.startswith("fan"):
                kind = "fan"
            elif "curtemp" in hl or ("sensor" in hl and "reading" in hl):
                kind = "temp"
        if kind:
            fan_cols = [k for k, c in enumerate(hc) if re.fullmatch(r"\d", c)] if kind == "psu" else []
            while i < len(lines) and lines[i].strip():
                row = lines[i].strip()
                if re.search(r"\s+is\s+\S", row) or re.search(r"Temperature (Value|State)", row, re.I):
                    break                       # a line form follows directly (IOS-XE 17: 'FAN PS-1 is OK')
                i += 1
                if re.fullmatch(r"[-\s]+", row) or row.startswith("("):
                    continue
                c = _cols(row)
                if len(c) < 2:
                    continue
                if kind == "psu":
                    if re.match(r"^(total|power|supply)\b", c[0], re.I):
                        continue
                    ident = c[0] if not re.fullmatch(r"\d+", c[0]) else f"PS{c[0]}"
                    if re.fullmatch(r"\d+[A-Z]", ident):
                        ident = f"Sw{ident[:-1]} PS-{ident[-1]}"
                    st = c[sidx] if len(c) > sidx else " ".join(c[1:])
                    if re.search(r"not\s*present", row, re.I):
                        st = "Not Present"
                    add(psu, "psu", ident, st)
                    for k in fan_cols:          # 'Fan States 0 1' of the power supplies (C9400 / C9500)
                        if len(c) > k:
                            add(fans, "fan", f"{ident} fan {hc[k]}", c[k])
                elif kind == "swfan":
                    if len(c) > sidx:
                        add(fans, "fan", f"Sw{c[0]} FAN {c[1]}", c[sidx])
                elif kind == "fan":
                    st = c[sidx] if len(c) > sidx else c[-1]
                    add(fans, "fan", c[0], st)
                else:
                    if "curtemp" in hl:              # NX-OS: Module Sensor MajorThresh MinorThres CurTemp Status
                        if len(c) < len(hc):
                            continue
                        ident = f"{c[0]} {c[1]}"
                        val = _num(c[hl.index("curtemp")])
                        crit = _num(c[next(k for k, x in enumerate(hl) if x.startswith("major"))])
                        warn = _num(c[next(k for k, x in enumerate(hl) if x.startswith("minor"))])
                        st = state(c[sidx])
                    else:                            # IOS-XE: Sensor Location State Reading
                        if not c[0].lower().startswith("temp") and "celsius" not in row.lower():
                            continue
                        ident = f"{c[0].replace('Temp:', '').strip()} {c[1] if len(c) > 1 else ''}".strip()
                        val = _num(c[hl.index("reading")]) if len(c) > hl.index("reading") else None
                        warn = crit = None
                        st = state(c[sidx]) if len(c) > sidx else None
                    if val is None or ("temp", ident) in seen:
                        continue
                    seen.add(("temp", ident))
                    temps.append({"id": ident, "value": val, "warn": warn, "crit": crit, "state": st})
            continue
        # ---- line forms of IOS / IOS-XE
        m = re.match(r"^(?:Switch\s+(\d+)\s*:?\s*)?FAN\s*(.*?)\s+is\s+(.+)$", line, re.I)
        if m:
            s = f"Sw{m.group(1)} " if m.group(1) else pre
            add(fans, "fan", f"{s}FAN {m.group(2)}".strip(), m.group(3))
            continue
        m = re.match(r"^(?:Switch\s+(\d+)\s*:?\s*)?(?:Internal\s+)?POWER(?:\s+SUPPLY)?\s*(\S*)\s+is\s+(.+)$", line, re.I)
        if m:
            s = f"Sw{m.group(1)} " if m.group(1) else pre
            add(psu, "psu", f"{s}PS {m.group(2)}".strip(), m.group(3))
            continue
        m = re.match(r"^(?:Switch\s+(\d+)\s*:?\s*)?(?:SYSTEM\s+)?TEMPERATURE\s+is\s+(.+)$", line, re.I)
        if m:
            s = f"Sw{m.group(1)} " if m.group(1) else pre
            cur_t = {"id": f"{s}system".strip(), "value": None, "warn": None, "crit": None, "state": state(m.group(2))}
            temps.append(cur_t)
            continue
        m = re.match(r"^(.*?)\s*Temperature Value\s*:\s*(-?\d+)", line, re.I)
        if m:
            where = (m.group(1) or "system").strip() or "system"
            ident = f"{pre}{where}".strip()
            if cur_t is not None and cur_t["value"] is None and where.lower() in ("system", ""):
                cur_t["value"] = float(m.group(2))
            else:
                cur_t = {"id": ident, "value": float(m.group(2)), "warn": None, "crit": None, "state": None}
                temps.append(cur_t)
            continue
        if cur_t is not None:
            m = re.match(r"^Temperature State\s*:\s*(\S+)", line, re.I)
            if m:
                cur_t["state"] = state(m.group(1)) or cur_t["state"]
                continue
            m = re.match(r"^Yellow Threshold\s*:\s*(-?\d+)", line, re.I)
            if m:
                cur_t["warn"] = float(m.group(1))
                continue
            m = re.match(r"^Red Threshold\s*:\s*(-?\d+)", line, re.I)
            if m:
                cur_t["crit"] = float(m.group(1))
                continue
    temps = [t for t in temps if t["value"] is not None or t["state"] is not None]
    if not (psu or fans or temps):
        return None
    return {"psu": psu, "fans": fans, "temps": temps}


# ---------------------------------------------------------------- memory
def parse_memory_ios(text):
    """'Processor Pool Total: 1590181168 Used: 410258520 Free: 1179922648' -> {total, used, pct}"""
    m = re.search(r"Processor\s+Pool\s+Total:\s*(\d+)\s+Used:\s*(\d+)", text or "", re.I)
    if not m or not int(m.group(1)):
        return None
    total, used = int(m.group(1)), int(m.group(2))
    return {"total": total, "used": used, "pct": round(100 * used / total, 1), "pool": "processor pool"}


def parse_memory_nxos(text):
    """'show system resources': 'Memory usage:   16400000K total,   8000000K used,   8400000K free'"""
    m = re.search(r"Memory usage:\s*(\d+)K total,\s*(\d+)K used", text or "", re.I)
    if not m or not int(m.group(1)):
        return None
    total, used = int(m.group(1)) * 1024, int(m.group(2)) * 1024
    return {"total": total, "used": used, "pct": round(100 * used / total, 1), "pool": "system memory"}


# ---------------------------------------------------------------- crash files
_MON = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_CRASH_NAME = re.compile(r"^(crashinfo|last_crashinfo|system-report|koops)|\.core(\.gz)?$", re.I)


def parse_crash_ios(text):
    """'dir crashinfo:' / 'dir flash: | include crashinfo' -> [{name, date}] (files only, newest first)."""
    if _err(text):
        return None
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*\d+\s+([-drwx]{4,})\s+(\d+)\s+(?:<no date>|([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s+"
                     r"(\d\d:\d\d:\d\d))?.*?\s(\S+)\s*$", line)
        if not m or m.group(1).startswith("d") or not int(m.group(2)):
            continue
        name = m.group(7)
        if not _CRASH_NAME.search(name):
            continue
        date = None
        if m.group(3) and m.group(3).lower() in _MON:
            date = f"{m.group(5)}-{_MON[m.group(3).lower()]:02d}-{int(m.group(4)):02d} {m.group(6)}"
        out.append({"name": name, "date": date})
    return sorted(out, key=lambda x: x["date"] or "", reverse=True)


def parse_cores_nxos(text):
    """'show cores': VDC Module Instance Process-name PID Date -> [{name, date}]"""
    if _err(text):
        return None
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*\d+\s+\d+\s+\d+\s+(\S+)\s+\d+\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", line)
        if m:
            out.append({"name": f"core of {m.group(1)}", "date": m.group(2)})
    return sorted(out, key=lambda x: x["date"], reverse=True)


# ---------------------------------------------------------------- collection
def collect(d, run, nxos=False, cpu_text=None):
    """d['hw'] = {env, mem, crash} – each None when the device does not report it."""
    if nxos:
        env = parse_environment(run("hw_env", ENV_NXOS))
        mem = parse_memory_nxos(cpu_text)
        crash = parse_cores_nxos(run("hw_crash", CRASH_NXOS))
    else:
        out = run("hw_env", ENV_IOS)
        if _err(out):
            out = run("hw_env", ENV_IOS_OLD)
        env = parse_environment(out)
        mem = parse_memory_ios(run("hw_mem", MEM_IOS))
        out = run("hw_crash", CRASH_IOS)
        if _err(out):
            out = run("hw_crash", CRASH_IOS_OLD)
        crash = parse_crash_ios(out)
    d["hw"] = {"env": env, "mem": mem, "crash": crash}


# ---------------------------------------------------------------- analysis
_RANK = {"na": 0, "ok": 1, "warn": 2, "crit": 3}


def _worst(*xs):
    return max(xs, key=lambda x: _RANK[x])


def _temp_level(t):
    v, st = t.get("value"), t.get("state")
    if st == "fail" or (v is not None and t.get("crit") is not None and v >= t["crit"]):
        return "crit"
    if st == "warn" or (v is not None and t.get("warn") is not None and v >= t["warn"]):
        return "warn"
    return "ok"


def _scan_time(topo, node=None):
    """The device clock (file dates are in device time), else the time of the scan."""
    for x in ((node or {}).get("clock"), topo.get("generated")):
        try:
            return datetime.fromisoformat(str(x)[:19])
        except (TypeError, ValueError):
            continue
    return datetime.now()


def analyze(topo):
    """Per polled device: {status: {psu, fan, temp, mem, crash}, level, …}, the findings and the counts.
    status values: ok | warn | crit | na (not reported)."""
    nodes, warn = {}, []
    counts = {"psu_fail": 0, "fan_fail": 0, "temp_warn": 0, "mem_high": 0, "crash": 0, "crash_recent": 0, "no_data": 0, "ok": 0}
    for n in sorted((n for n in topo["nodes"] if n.get("managed")), key=lambda n: str(n["id"])):
        hw = n.get("hw")
        if hw is None:
            continue               # scanned with an older version
        nid = n["id"]
        env = hw.get("env") or {}
        rec = {"status": {"psu": "na", "fan": "na", "temp": "na", "mem": "na", "crash": "na"}}
        # power supplies
        ps = env.get("psu") or []
        if ps:
            bad = [p["id"] for p in ps if p["state"] == "fail"]
            rec["psu"] = {"ok": sum(p["state"] == "ok" for p in ps), "fail": bad,
                          "absent": sum(p["state"] == "absent" for p in ps), "list": ps}
            rec["status"]["psu"] = "crit" if bad else "warn" if any(p["state"] == "warn" for p in ps) else "ok"
            if bad:
                counts["psu_fail"] += 1
                left = rec["psu"]["ok"]
                warn.append({"node": nid, "level": "crit", "kind": "psu",
                             "text": f"{nid}: power supply {', '.join(bad)} failed"
                                     + (" – the device runs without power redundancy" if left else "")})
        # fans
        fs = env.get("fans") or []
        if fs:
            bad = [f["id"] for f in fs if f["state"] == "fail"]
            rec["fans"] = {"ok": sum(f["state"] == "ok" for f in fs), "fail": bad, "list": fs}
            rec["status"]["fan"] = "crit" if bad else "warn" if any(f["state"] == "warn" for f in fs) else "ok"
            if bad:
                counts["fan_fail"] += 1
                warn.append({"node": nid, "level": "crit", "kind": "fan", "text": f"{nid}: fan {', '.join(bad)} failed"})
        # temperature: the hottest sensor, the worst state
        ts = env.get("temps") or []
        if ts:
            lv = [(t, _temp_level(t)) for t in ts]
            worst_t, worst_l = max(lv, key=lambda x: (_RANK[x[1]], x[0].get("value") or -999))
            hot = max((t for t in ts if t.get("value") is not None), key=lambda t: t["value"], default=None)
            show = worst_t if worst_l != "ok" or hot is None else hot
            rec["temp"] = {"value": show.get("value"), "sensor": show["id"], "warn": show.get("warn"),
                           "crit": show.get("crit"), "list": ts}
            rec["status"]["temp"] = worst_l
            if worst_l != "ok":
                counts["temp_warn"] += 1
                thr = worst_t.get("crit") if worst_l == "crit" else worst_t.get("warn")
                v = worst_t.get("value")
                warn.append({"node": nid, "level": worst_l, "kind": "temp",
                             "text": f"{nid}: temperature {'%g °C' % v if v is not None else worst_t.get('state')}"
                                     f" at {worst_t['id']}"
                                     + (f" – above the {'red' if worst_l == 'crit' else 'yellow'} threshold of {thr:g} °C"
                                        if thr is not None else f" – the switch reports it as {'critical' if worst_l == 'crit' else 'too warm'}")})
        # memory
        m = hw.get("mem")
        if m:
            rec["mem"] = m
            lvl = "crit" if m["pct"] >= MEM_CRIT else "warn" if m["pct"] >= MEM_WARN else "ok"
            rec["status"]["mem"] = lvl
            if lvl != "ok":
                counts["mem_high"] += 1
                warn.append({"node": nid, "level": lvl, "kind": "mem",
                             "text": f"{nid}: memory {m['pct']:g} % used ({m.get('pool') or 'memory'})"})
        # crash files: recent ones are a warning, older ones only a note
        cr = hw.get("crash")
        if cr is not None:
            rec["crash"] = {"count": len(cr), "last": cr[0] if cr else None}
            rec["status"]["crash"] = "ok"
            if cr:
                last, now = cr[0], _scan_time(topo, n)
                try:
                    recent = last["date"] and datetime.fromisoformat(last["date"]) >= now - timedelta(days=CRASH_RECENT_DAYS)
                except ValueError:
                    recent = False
                rec["status"]["crash"] = "warn" if recent else "ok"
                counts["crash"] += 1
                counts["crash_recent"] += bool(recent)
                warn.append({"node": nid, "level": "warn" if recent else "info", "kind": "crash",
                             "text": f"{nid}: {len(cr)} crash file(s), the latest {last['name']}"
                                     + (f" from {last['date'][:10]}" if last.get("date") else "")
                                     + ("" if recent else " – older than 30 days, delete it after the analysis")})
        st = rec["status"]
        rec["level"] = _worst(*st.values())
        if all(v == "na" for k, v in st.items() if k != "crash"):
            counts["no_data"] += 1
        elif rec["level"] == "ok":
            counts["ok"] += 1
        nodes[nid] = rec
    return {"nodes": nodes, "warnings": warn, "counts": counts}
