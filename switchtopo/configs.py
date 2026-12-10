"""Download of running configurations: read 'show running-config' on demand (one, several or all devices).

Only a show command – nothing is changed on the device. The configurations are kept in memory only (for at most
JOB_TTL seconds, until downloaded or the server stops) and are never written to disk; secrets are masked by default.
"""
import datetime
import io
import re
import threading
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor

from . import parsers as P
from .collector import SessionError

JOB_TTL = 15 * 60
WORKERS = 8
CMD = "show running-config"
MASK = "<removed>"

# (regex, description) – group 1 is kept, the rest of the match is replaced by MASK.
# A secret token is one word; quoted NX-OS secrets ("...") count as one token.
_TOK = r'(?:"[^"]*"|\S+)'
_N = r"(?:\d+\s+)?"           # encryption type (0, 5, 6, 7, 8, 9)
_RULES = [
    (rf"^(\s*enable\s+(?:secret|password)\s+(?:level\s+\d+\s+)?{_N}){_TOK}", "enable secret/password"),
    (rf"^(\s*username\s+\S+\s+.*?\b(?:secret|password)\s+{_N}){_TOK}", "local user"),
    (rf"^(\s*(?:password|secret)\s+(?!encryption\b){_N}){_TOK}", "line / user password"),
    (rf"^(\s*snmp-server\s+community\s+){_TOK}", "SNMP community"),
    (rf"^(\s*snmp-server\s+host\s+\S+\s+(?:informs\s+|traps\s+)?(?:version\s+(?:1|2c)\s+)?)(?!version\b|informs\b|traps\b){_TOK}", "SNMP host community"),
    (rf"^(\s*snmp-server\s+user\s+.*?\bauth\s+(?:md5|sha\S*)\s+){_TOK}", "SNMPv3 auth key"),
    (rf"^(\s*snmp-server\s+user\s+.*?\bpriv\s+(?:aes-?\d*\s+|des\s+|3des\s+)?){_TOK}", "SNMPv3 priv key"),
    (rf"^(\s*(?:tacacs-server\s+|radius-server\s+)?key\s+(?!chain\b|config-key\b|\d+\s*$){_N}){_TOK}", "TACACS/RADIUS key"),
    (rf"^(\s*(?:tacacs-server|radius-server)\s+host\s+\S+.*?\bkey\s+{_N}){_TOK}", "TACACS/RADIUS key"),
    (rf"^(\s*server-private\s+\S+.*?\bkey\s+{_N}){_TOK}", "TACACS/RADIUS key"),
    (rf"^(\s*key-string\s+{_N}){_TOK}", "key chain key"),
    (rf"(\bmessage-digest-key\s+\d+\s+md5\s+{_N}){_TOK}", "OSPF MD5 key"),
    (rf"(\bauthentication-key\s+(?:\d+\s+md5\s+)?{_N}){_TOK}", "authentication key"),
    (rf"(\bstandby\s+(?:\d+\s+)?authentication\s+(?!md5\s+key-chain\b)(?:md5\s+key-string\s+{_N}|text\s+)?){_TOK}", "HSRP authentication"),
    (rf"^(\s+authentication\s+(?:md5\s+key-string|text)\s+{_N}){_TOK}", "HSRP/VRRP authentication (NX-OS)"),
    (rf"(\bvrrp\s+\d+\s+authentication\s+(?:text\s+|md5\s+key-string\s+{_N})){_TOK}", "VRRP authentication"),
    (rf"^(\s*crypto\s+isakmp\s+key\s+{_N}){_TOK}", "IKE pre-shared key"),
    (rf"(\bpre-shared-key\s+(?:local\s+|remote\s+)?(?:address\s+\S+\s+(?:\S+\s+)?key\s+)?{_N}){_TOK}", "pre-shared key"),
    (rf"(\bneighbor\s+\S+\s+password\s+{_N}){_TOK}", "BGP password"),
    (rf"(\bwpa-psk\s+(?:ascii|hex)\s+{_N}){_TOK}", "WPA PSK"),
    (rf"(\bppp\s+(?:chap|pap)\s+(?:password|sent-username\s+\S+\s+password)\s+{_N}){_TOK}", "PPP password"),
    (rf"^(\s*ip\s+(?:ftp|http\s+client)\s+password\s+{_N}){_TOK}", "client password"),
    (rf"^(\s*(?:tacacs|radius)\s+server\s+\S+\s*$)()", None),        # block header, nothing to mask
]
_RULES = [(re.compile(r, re.I), d) for r, d in _RULES if d]


def mask(text):
    """Replace passwords, keys and communities by '<removed>'. -> (text, number of masked lines)."""
    out, n = [], 0
    for line in text.splitlines():
        new = line
        for rx, _ in _RULES:
            new = rx.sub(lambda m: m.group(1) + MASK, new)
        if new != line:
            n += 1
        out.append(new)
    return "\n".join(out) + ("\n" if text.endswith("\n") else ""), n


def _clean(text):
    """Drop the CLI noise in front of the configuration ('Building configuration...', 'Current configuration')."""
    lines = text.splitlines()
    while lines and (not lines[0].strip() or lines[0].startswith(("Building configuration", "Current configuration",
                                                                     "!Command:", "!Running configuration last done",
                                                                     "!Time:"))):
        lines.pop(0)
    return "\n".join(lines).rstrip() + "\n"


def check(text):
    """None if the output is a configuration, else the reason."""
    if not text or not text.strip():
        return "empty output"
    if P.is_error(text) or "% Invalid input" in text or "% Authorization failed" in text or "% Permission denied" in text:
        return ("no access – 'show running-config' needs privilege 15 (or the command authorized in AAA); "
                "an enable secret in the credentials also helps")
    if not re.search(r"^(hostname|switchname|version)\s", text, re.M):
        return "output does not look like a configuration"
    return None


def filename(host, when):
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", host or "device").strip("_") or "device"
    return f"{safe}_{when:%Y-%m-%d_%H%M}.cfg"


class Jobs:
    """Running config jobs in memory. Each job: {id, created, mask, items: {node id: {...}}}."""

    def __init__(self):
        self.jobs = {}
        self.lock = threading.Lock()

    def _gc(self):
        now = time.time()
        for k in [k for k, j in self.jobs.items() if now - j["created"] > JOB_TTL]:
            self.jobs.pop(k, None)

    def start(self, discovery, nodes, do_mask=True):
        with self.lock:
            self._gc()
            jid = uuid.uuid4().hex[:12]
            items = {n["id"]: {"id": n["id"], "host": n.get("hostname") or n["id"], "ip": n.get("ip"), "status": "queued",
                               "lines": 0, "masked": 0, "error": None, "text": None, "at": None, "seconds": None}
                     for n in nodes}
            job = {"id": jid, "created": time.time(), "mask": bool(do_mask), "items": items, "done": False}
            self.jobs[jid] = job

        def one(n):
            it = items[n["id"]]
            it["status"] = "reading"
            t0 = time.time()
            try:
                with discovery.session(n["ip"], n["id"]) as s:
                    out = s.run(CMD)
                why = check(out)
                if why:
                    it.update(status="error", error=why)
                    return
                text = _clean(out)
                if job["mask"]:
                    text, it["masked"] = mask(text)
                it.update(status="done", text=text, lines=text.count("\n"), at=datetime.datetime.now())
            except SessionError as e:
                it.update(status="error", error=str(e))
            except Exception as e:      # never let one device stop the others
                it.update(status="error", error=f"{e.__class__.__name__}: {e}")
            finally:
                it["seconds"] = round(time.time() - t0, 1)

        def work():
            try:
                with ThreadPoolExecutor(max_workers=WORKERS) as ex:
                    list(ex.map(one, nodes))
            finally:
                try:
                    discovery.close()
                finally:
                    job["done"] = True

        threading.Thread(target=work, daemon=True).start()
        return jid

    def get(self, jid):
        with self.lock:
            self._gc()
            return self.jobs.get(jid)

    @staticmethod
    def status(job):
        its = list(job["items"].values())
        return {"job": job["id"], "done": job["done"], "mask": job["mask"],
                "ready": sum(1 for i in its if i["status"] == "done"),
                "items": [{k: v for k, v in i.items() if k not in ("text", "at")} for i in its]}

    @staticmethod
    def file(job, node_id):
        it = job["items"].get(node_id)
        if not it or it["status"] != "done":
            return None, None
        return filename(it["host"], it["at"]), it["text"]

    @staticmethod
    def zip(job):
        """ZIP (in memory) with one .cfg per device and a README with the failed devices."""
        buf = io.BytesIO()
        now = datetime.datetime.now()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            bad = []
            for it in job["items"].values():
                if it["status"] == "done":
                    z.writestr(filename(it["host"], it["at"]), it["text"])
                else:
                    bad.append(f"{it['host']} ({it['ip']}): {it['error'] or it['status']}")
            info = [f"Running configurations read by YANT on {now:%Y-%m-%d %H:%M}",
                    "Secrets masked (passwords, keys, SNMP communities): " + ("yes" if job["mask"] else "NO – handle with care"),
                    ""]
            if bad:
                info += ["Not read:"] + [f"  {b}" for b in bad]
            z.writestr("_README.txt", "\n".join(info) + "\n")
        return f"running-configs_{now:%Y-%m-%d_%H%M}.zip", buf.getvalue()
