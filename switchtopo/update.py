"""Update notice: at start, ask GitHub once whether a newer YANT release exists.

Notice only – YANT downloads and installs nothing. The UI shows the new version, its notes (as plain text) and a
link to the release page on GitHub; updating is done by hand.

What leaves the PC: one HTTPS request to api.github.com (the public release list of the repository) – no scan data,
no inventory, no credentials. GitHub sees the IP address and the time. Switch it off in inventory.yaml:
    update_check: false
A private repository is not visible without a login: then the check finds nothing (no error in the UI).
"""
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request

from . import __version__

log = logging.getLogger(__name__)

REPO = "bmauerhofer/yant"           # fixed: the source never comes from a request or the inventory
API = f"https://api.github.com/repos/{REPO}/releases/latest"
REPO_API = f"https://api.github.com/repos/{REPO}"
PAGE = f"https://github.com/{REPO}/"
TIMEOUT = 6
NOTES_MAX = 1500

# state: "off" | "checking" | "newer" | "current" | "no_release" | "no_repo" | "failed"
_state = {"enabled": True, "checked": None, "current": __version__, "latest": None, "newer": False,
          "url": None, "date": None, "notes": "", "error": None, "state": "checking"}
_lock = threading.Lock()


def parse_version(v):
    """'v1.0.5' / '1.0.5' -> (1, 0, 5); None if it is not a plain version number."""
    m = re.match(r"^\s*v?(\d+(?:\.\d+){0,3})\s*$", str(v or ""))
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def is_newer(latest, current=__version__):
    a, b = parse_version(latest), parse_version(current)
    if not a or not b:
        return False
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))


def plain_notes(body):
    """Release notes as short plain text: markdown marks removed, at most NOTES_MAX characters. The UI shows it
    as text (escaped), never as HTML."""
    out = []
    for line in str(body or "").replace("\r", "").split("\n"):
        line = re.sub(r"^\s*#+\s*", "", line)
        line = re.sub(r"^\s*[-*+]\s+", "• ", line)
        line = re.sub(r"\*\*|__|`", "", line)
        line = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", line)
        if line.strip() or (out and out[-1]):
            out.append(line.rstrip())
    txt = "\n".join(out).strip()
    return txt if len(txt) <= NOTES_MAX else txt[:NOTES_MAX].rsplit("\n", 1)[0] + "\n…"


def from_release(rel, current=__version__):
    """GitHub release JSON -> the fields of the notice. The link is only taken if it points at this repository."""
    tag = rel.get("tag_name") or ""
    url = rel.get("html_url") or ""
    if not url.startswith(PAGE):
        url = PAGE + "releases/latest"
    latest = tag.lstrip("vV") if parse_version(tag) else None
    return {"latest": latest, "newer": bool(latest) and is_newer(latest, current), "url": url,
            "date": (rel.get("published_at") or "")[:10] or None, "notes": plain_notes(rel.get("body"))}


def _get(url, opener):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "User-Agent": f"YANT/{__version__}"})
    with (opener or urllib.request.urlopen)(req, timeout=TIMEOUT) as r:       # certificate check stays on
        return json.loads(r.read(1 << 20).decode("utf-8"))


def _done(**kw):
    with _lock:
        _state.update(kw, checked=time.strftime("%Y-%m-%dT%H:%M:%S"))


def check(enabled=True, opener=None):
    """Ask GitHub once (blocking, short timeout). Outcome in 'state':
    newer / current – a release was found; no_release – the repository is visible but has no release yet (a normal
    state, not an error); no_repo – the repository is not visible (private, renamed, deleted); failed – no answer
    (offline, proxy, certificate, rate limit). Only 'newer' shows a notice in the UI."""
    with _lock:
        _state.update(enabled=bool(enabled), error=None, latest=None, newer=False, url=None, date=None, notes="",
                      state="checking" if enabled else "off")
    if not enabled:
        return status()
    try:
        rel = _get(API, opener)
        res = from_release(rel if isinstance(rel, dict) else {})
        _done(state="newer" if res["newer"] else "current", **res)
        if res["newer"]:
            log.info("YANT %s is available: %s", res["latest"], res["url"])
        return status()
    except urllib.error.HTTPError as e:
        if e.code != 404:
            _done(state="failed", error=f"GitHub answered HTTP {e.code}")
            log.info("update check: HTTP %s", e.code)
            return status()
    except (OSError, ValueError) as e:      # offline, proxy, timeout, certificate, bad JSON
        _done(state="failed", error=str(getattr(e, "reason", e))[:200])
        log.info("update check failed: %s", e)
        return status()
    # 404 for 'latest release': GitHub says the same for 'no release' and 'repository not visible' – ask which
    try:
        _get(REPO_API, opener)
        _done(state="no_release")
        log.info("update check: no release published yet")
    except urllib.error.HTTPError as e:
        _done(state="no_repo" if e.code == 404 else "failed",
              error=None if e.code == 404 else f"GitHub answered HTTP {e.code}")
        log.info("update check: repository %s not reachable (HTTP %s)", REPO, e.code)
    except (OSError, ValueError) as e:
        _done(state="failed", error=str(getattr(e, "reason", e))[:200])
    return status()


def check_async(enabled=True, on_done=None):
    def run():
        s = check(enabled)
        if on_done:
            try:
                on_done(s)
            except Exception:
                pass
    t = threading.Thread(target=run, name="update-check", daemon=True)
    t.start()
    return t


def status():
    with _lock:
        return dict(_state)
