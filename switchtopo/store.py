"""Loading/saving of inventory, topology and layout."""
import json
import os
import re
import tempfile
import threading
import time

import yaml

# one writer at a time (web UI requests run in threads: login IP + tier saved at once must not overwrite each other)
WRITE_LOCK = threading.RLock()
INV_HEADER = "# YANT – settings (last saved via the web UI, without password)\n"


def atomic_write(path, text):
    """Write via a temporary file in the same folder and rename it: a reader never sees half a file, and a crash
    while writing leaves the old file intact. On Windows a reader may hold the file for a moment: retried."""
    d = os.path.dirname(os.path.abspath(path))
    with WRITE_LOCK:
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".part", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            for i in range(20):
                try:
                    os.replace(tmp, path)
                    break
                except PermissionError:
                    if i == 19:
                        raise
                    time.sleep(0.05 * (i + 1))
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise


def write_json(path, data, **kw):
    atomic_write(path, json.dumps(data, **kw))


def update_inventory(path, new):
    """Save the settings as dict 'new' into inventory.yaml, changing only the top-level keys that differ: comments,
    order and formatting of everything else stay as written by hand. Falls back to writing the whole file if the
    result would not read back exactly as 'new' (unusual YAML)."""
    with WRITE_LOCK:
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except FileNotFoundError:
            text = ""
        try:
            old = (yaml.safe_load(text) or {}) if text else {}
        except yaml.YAMLError:
            old = None
        out = None
        if isinstance(old, dict):
            lines = text.splitlines(keepends=True)
            starts = [(i, m.group(1)) for i, l in enumerate(lines) for m in [re.match(r"^([A-Za-z_][\w-]*)\s*:", l)] if m]
            blocks = {}
            for j, (i, k) in enumerate(starts):
                e = starts[j + 1][0] if j + 1 < len(starts) else len(lines)
                while e > i + 1 and (not lines[e - 1].strip() or lines[e - 1].lstrip().startswith("#")):
                    e -= 1      # comments above the next key belong to it
                blocks[k] = (i, e)
            if len(blocks) == len(starts):           # no duplicate keys
                edits, appended = [], []
                for k in [k for k in list(old) + [k for k in new if k not in old] if old.get(k) != new.get(k)]:
                    dump = yaml.safe_dump({k: new[k]}, sort_keys=False, allow_unicode=True) if k in new else ""
                    if k in blocks:
                        edits.append((blocks[k][0], blocks[k][1], dump))
                    elif dump:
                        appended.append(dump)
                res = list(lines)
                for a, e, dump in sorted(edits, reverse=True):
                    res[a:e] = [dump]
                out = "".join(res)
                if appended:
                    if out and not out.endswith("\n"):
                        out += "\n"
                    out += "".join(appended)
                try:
                    if (yaml.safe_load(out) or {}) != new:
                        out = None
                except yaml.YAMLError:
                    out = None
        if out is None:
            out = INV_HEADER + yaml.safe_dump(new, sort_keys=False, allow_unicode=True)
        atomic_write(path, out)

NOTE_MAX = 1000


def device_notes(inv):
    """{hostname (lower case): {"text", "at"}} from 'notes:' in inventory.yaml (free text per device, set in the UI).
    Own key, not under 'devices:' – an entry there would also keep an end device in the plan."""
    out = {}
    raw = (inv or {}).get("notes")
    if not isinstance(raw, dict):
        return out
    for host, v in raw.items():
        if isinstance(v, dict):
            text, at = v.get("text"), v.get("at")
        else:
            text, at = v, None
        text = str(text or "").strip()
        if host and text:
            out[str(host).strip().lower()] = {"text": text[:NOTE_MAX], "at": str(at) if at else None}
    return out


ARCHIVE_DIR = "archive"
ARCHIVE_META = "archive.json"
# which archive the current network map was opened from (it is saved back there when another one is opened)
ARCHIVE_SOURCE = ".archive_source.json"
# stays in the data folder when archiving: the archive itself, trusted jumphost host keys, OUI lists
ARCHIVE_KEEP = {ARCHIVE_DIR, "known_hosts", "oui.csv", "oui_custom.csv", ARCHIVE_SOURCE, "logs"}   # logs: see logs.py
_AID_RX = re.compile(r"[\w.-]+", flags=re.A)
ARCHIVE_EXPORT_MARK = "yant-archive.json"     # marks an exported archive file (.yant)
IMPORT_MAX_BYTES = 4 << 30                     # unpacked size of an imported archive at most 4 GB
IMPORT_MAX_FILES = 200000


def _map_entry(name):
    """Does this top-level name belong to a network map (and so into an archive)? Not the archive folder, the trusted
    host keys, the OUI lists, the logs and temporary files. Compared as Windows does: 'Known_Hosts' or 'known_hosts.'
    is the same file there – an imported archive must not overwrite the trusted host keys that way."""
    n = str(name).lower().rstrip(". ")
    return bool(n) and n not in {k.lower() for k in ARCHIVE_KEEP} and not n.startswith((".tmp-", "yant.log"))


def _copy(src, dst):
    import shutil
    if os.path.isdir(src):
        shutil.copytree(src, dst)
    else:
        shutil.copy2(src, dst)


def _same(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _move(src, dst):
    """Rename (same folder tree); on Windows a reader or Dropbox may hold a file for a moment: retried."""
    for i in range(20):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == 19:
                raise
            time.sleep(0.05 * (i + 1))


def _rmdir_quiet(path, tries=10):
    """Remove an empty folder; a sync client (Dropbox, OneDrive) may hold it for a while – then it stays and is
    removed later (it has no archive.json, so it is not listed)."""
    for i in range(tries):
        try:
            os.rmdir(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(0.1 * (i + 1))
    return False


from . import layout as L  # noqa: E402
from .analysis import analyze  # noqa: E402


class Store:
    def __init__(self, data_dir="data", inventory="inventory.yaml"):
        self.data_dir = data_dir
        self.inventory_path = inventory
        os.makedirs(data_dir, exist_ok=True)

    # Pfade
    @property
    def topo_path(self):
        return os.path.join(self.data_dir, "topology.json")

    @property
    def layout_path(self):
        return os.path.join(self.data_dir, "layout.json")

    # ------------------------------------------------------------ archive / start over
    @property
    def archive_dir(self):
        return os.path.join(self.data_dir, ARCHIVE_DIR)

    def _data_entries(self):
        """Files and folders of the current network map (scan data, history, layout) – not the archive,
        not the trusted jumphost host keys, not the OUI lists and not the log files (yant.log*, logs/)."""
        try:
            names = os.listdir(self.data_dir)
        except FileNotFoundError:
            return []
        return sorted(n for n in names if _map_entry(n))

    def has_data(self):
        return bool(self._data_entries())

    def _meta(self, aid):
        try:
            with open(os.path.join(self.archive_dir, aid, ARCHIVE_META), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def opened_from(self):
        """Id of the archive the current network map was opened from (None: a map of its own, or none)."""
        try:
            with open(os.path.join(self.data_dir, ARCHIVE_SOURCE), encoding="utf-8") as f:
                aid = (json.load(f) or {}).get("id")
        except (OSError, ValueError, AttributeError):
            return None
        if not self._data_entries():
            return None
        return aid if isinstance(aid, str) and _AID_RX.fullmatch(aid) and self._meta(aid) else None

    def _set_opened_from(self, aid):
        p = os.path.join(self.data_dir, ARCHIVE_SOURCE)
        if aid:
            write_json(p, {"id": aid})
        else:
            try:
                os.remove(p)
            except FileNotFoundError:
                pass

    def archives(self):
        """Archived network maps, newest first: [{id, name, archived_at, generated, switches, devices, open}].
        open: the current network map was opened from this archive."""
        import shutil
        out = []
        try:
            ids = os.listdir(self.archive_dir)
        except FileNotFoundError:
            return out
        cur = self.opened_from()
        for aid in ids:
            p = os.path.join(self.archive_dir, aid)
            if aid.startswith(".old-"):           # previous version of an archive that was saved back (was locked)
                shutil.rmtree(p, ignore_errors=True)
                continue
            if aid.startswith("."):
                continue
            meta = self._meta(aid)
            if meta is None:                      # left over (folder was locked): remove if empty
                _rmdir_quiet(p, tries=1)
                continue
            out.append(dict(meta, id=aid, open=aid == cur))
        return sorted(out, key=lambda m: m.get("archived_at") or "", reverse=True)

    def archive_full(self, aid):
        """The network map of an archive as full() builds it – for the compare mode, read only: the archive is copied
        into a temporary folder first (full() may save a layout), so it stays exactly as it was. The copy goes to the
        system temp folder, not into the data folder: no sync client (Dropbox, OneDrive) picks it up or holds it."""
        import shutil
        import tempfile
        if not isinstance(aid, str) or not _AID_RX.fullmatch(aid) or aid.startswith(".") or self._meta(aid) is None:
            raise ValueError("Archive not found.")
        meta = self._meta(aid)
        tmp = tempfile.mkdtemp(prefix="yant-cmp-")
        try:
            src = os.path.join(self.archive_dir, aid)
            with WRITE_LOCK:
                for e in os.listdir(src):
                    if e == ARCHIVE_META:
                        continue
                    s = os.path.join(src, e)
                    (shutil.copytree if os.path.isdir(s) else shutil.copy2)(s, os.path.join(tmp, e))
            full = Store(tmp, self.inventory_path).full()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        if full is None:
            raise ValueError("The archive has no network map.")
        full["archive"] = dict(meta, id=aid)
        return full

    def _summary(self, name, now):
        try:
            topo = self.topology() or {}
        except (OSError, ValueError):
            topo = {}
        return {"name": name, "archived_at": now.isoformat(timespec="seconds"), "generated": topo.get("generated"),
                "switches": sum(1 for n in topo.get("nodes") or [] if n.get("managed")),
                "devices": len(topo.get("nodes") or [])}

    def archive(self, name):
        """Move the current data into an archive – the map starts empty afterwards. A map that was opened from an
        archive and keeps that archive's name is saved back into it; any other name makes a new archive
        data/archive/<timestamp-name>/. inventory.yaml (seeds, credentials, settings) is not touched."""
        import datetime
        import shutil
        name = " ".join(str(name or "").split())[:80]
        if not name:
            raise ValueError("Enter a name for the archive.")
        with WRITE_LOCK:
            entries = self._data_entries()
            if not entries:
                raise ValueError("There is no data to archive.")
            now = datetime.datetime.now()
            meta = self._summary(name, now)
            src = self.opened_from()
            if src and (self._meta(src) or {}).get("name") == name:
                # save back: new content in a hidden folder, then swap it with the old one
                tmp = os.path.join(self.archive_dir, f".new-{src}")
                shutil.rmtree(tmp, ignore_errors=True)
                os.makedirs(tmp)
                moved = []
                try:
                    for e in entries:
                        _move(os.path.join(self.data_dir, e), os.path.join(tmp, e))
                        moved.append(e)
                    write_json(os.path.join(tmp, ARCHIVE_META), meta, ensure_ascii=False, indent=1)
                    old = os.path.join(self.archive_dir, f".old-{src}-{now:%H%M%S%f}")
                    _move(os.path.join(self.archive_dir, src), old)
                except BaseException:
                    for e in moved:               # nothing half done: the map stays where it was
                        _move(os.path.join(tmp, e), os.path.join(self.data_dir, e))
                    shutil.rmtree(tmp, ignore_errors=True)
                    raise
                try:
                    _move(tmp, os.path.join(self.archive_dir, src))
                except BaseException:
                    _move(old, os.path.join(self.archive_dir, src))      # keep the old version listed
                    for e in moved:                                     # and the map where it was
                        _move(os.path.join(tmp, e), os.path.join(self.data_dir, e))
                    shutil.rmtree(tmp, ignore_errors=True)
                    raise
                shutil.rmtree(old, ignore_errors=True)
                self._set_opened_from(None)
                return dict(meta, id=src, updated=True)
            slug = re.sub(r"[^\w.-]+", "_", name, flags=re.A).strip("_.")[:40] or "archive"
            aid = f"{now:%Y%m%d-%H%M%S}-{slug}"
            n = 2
            while os.path.exists(os.path.join(self.archive_dir, aid)):      # two archives in the same second
                aid = f"{now:%Y%m%d-%H%M%S}-{slug}-{n}"
                n += 1
            dest = os.path.join(self.archive_dir, aid)
            os.makedirs(dest)
            # the description first: if moving stops half way, the archive is still listed and can be restored
            write_json(os.path.join(dest, ARCHIVE_META), meta, ensure_ascii=False, indent=1)
            for e in entries:
                _move(os.path.join(self.data_dir, e), os.path.join(dest, e))
            self._set_opened_from(None)
            return dict(meta, id=aid)

    def restore(self, aid):
        """Open an archive as the current network map. The archive is copied, so it stays in the list. The current
        map is saved first: back into its own archive if it was opened from one, otherwise as a new archive
        'Before restoring …' – nothing is ever deleted."""
        if not _AID_RX.fullmatch(str(aid or "")) or aid in (".", "..") or aid.startswith("."):
            raise ValueError("Unknown archive.")
        src = os.path.join(self.archive_dir, aid)
        with WRITE_LOCK:
            meta = self._meta(aid)
            if meta is None or not os.path.isdir(src):
                raise ValueError("Unknown archive.")
            saved = None
            if self._data_entries():
                cur = self.opened_from()
                if cur == aid:
                    return {"restored": dict(meta, id=aid), "archived_current": None, "already_open": True}
                saved = self.archive((self._meta(cur) or {}).get("name") if cur else f"Before restoring {meta['name']}")
            kept = [os.path.join(self.data_dir, k) for k in ARCHIVE_KEEP if os.path.exists(os.path.join(self.data_dir, k))]
            for e in sorted(os.listdir(src)):
                if e == ARCHIVE_META or not _map_entry(e):     # never host keys, OUI lists, logs from an archive
                    continue
                dest = os.path.join(self.data_dir, e)
                if os.path.exists(dest) and any(_same(dest, k) for k in kept):
                    continue                                   # another name of a kept file (Windows short name)
                _copy(os.path.join(src, e), dest)
            self._set_opened_from(aid)
        return {"restored": dict(meta, id=aid), "archived_current": saved}

    def _trash(self, tag):
        """A hidden folder in the archive for things to delete: renamed there first (quick, all or nothing for
        the list), removed afterwards. What a sync client still holds is removed at the next archives()."""
        import datetime
        os.makedirs(self.archive_dir, exist_ok=True)
        return os.path.join(self.archive_dir, f".old-{tag}-{datetime.datetime.now():%Y%m%d%H%M%S%f}")

    def delete_archive(self, aid):
        """Delete one archive for good. If the current map was opened from it, the map stays (as a map of its own)."""
        import shutil
        if not _AID_RX.fullmatch(str(aid or "")) or aid.startswith("."):
            raise ValueError("Unknown archive.")
        with WRITE_LOCK:
            meta = self._meta(aid)
            if meta is None:
                raise ValueError("Unknown archive.")
            if self.opened_from() == aid:
                self._set_opened_from(None)
            trash = self._trash(aid)
            _move(os.path.join(self.archive_dir, aid), trash)
            shutil.rmtree(trash, ignore_errors=True)
        return {"deleted": dict(meta, id=aid)}

    def export_archive(self, aid, fileobj):
        """Write one archive as a .yant file (a ZIP: archive.json + the archived data) to fileobj.
        Returns (file name, meta). Passwords are never in an archive; switch outputs and configurations are."""
        import zipfile
        if not _AID_RX.fullmatch(str(aid or "")) or aid.startswith("."):
            raise ValueError("Unknown archive.")
        src = os.path.join(self.archive_dir, aid)
        with WRITE_LOCK:
            meta = self._meta(aid)
            if meta is None or not os.path.isdir(src):
                raise ValueError("Unknown archive.")
            from . import __version__
            with zipfile.ZipFile(fileobj, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
                z.writestr(ARCHIVE_EXPORT_MARK, json.dumps({"format": 1, "yant": __version__, "id": aid}))
                for root, _dirs, files in os.walk(src):
                    for f in sorted(files):
                        full = os.path.join(root, f)
                        z.write(full, os.path.relpath(full, src).replace(os.sep, "/"))
        safe = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "_", meta.get("name") or aid).strip(" ._")[:80] or "archive"
        return f"YANT {safe}.yant", dict(meta, id=aid)

    def import_archive(self, path):
        """Add a .yant file (from export_archive) as a new archive; the file is checked before anything is unpacked.
        A name that already exists gets ' (2)', ' (3)' … Returns the new archive's meta."""
        import datetime
        import shutil
        import zipfile
        try:
            z = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError):
            raise ValueError("This is not a YANT archive file (.yant).") from None
        with z:
            infos = z.infolist()
            names = {i.filename for i in infos}
            if ARCHIVE_META not in names:
                raise ValueError("This file does not contain a YANT archive (archive.json is missing).")
            total = 0
            for i in infos:
                n = i.filename
                parts = n.replace("\\", "/").split("/")
                if n.startswith(("/", "\\")) or ":" in n or ".." in parts or (i.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError(f"The archive file contains an unsafe path ({n}) – not imported.")
                total += i.file_size
            if len(infos) > IMPORT_MAX_FILES or total > IMPORT_MAX_BYTES:
                raise ValueError("The archive file is too large to import.")
            try:
                meta = json.loads(z.read(ARCHIVE_META).decode("utf-8"))
                assert isinstance(meta, dict) and str(meta.get("name") or "").strip()
            except Exception:
                raise ValueError("The archive description (archive.json) is damaged.") from None
            with WRITE_LOCK:
                taken = {str(a.get("name")) for a in self.archives()}
                base = " ".join(str(meta["name"]).split())[:72]
                name, n = base, 2
                while name in taken:
                    name = f"{base} ({n})"
                    n += 1
                now = datetime.datetime.now()
                meta = dict(meta, name=name, imported_at=now.isoformat(timespec="seconds"))
                meta.pop("id", None)
                meta.pop("open", None)
                meta.setdefault("archived_at", now.isoformat(timespec="seconds"))
                slug = re.sub(r"[^\w.-]+", "_", name, flags=re.A).strip("_.")[:40] or "archive"
                aid = f"{now:%Y%m%d-%H%M%S}-{slug}"
                k = 2
                while os.path.exists(os.path.join(self.archive_dir, aid)):
                    aid = f"{now:%Y%m%d-%H%M%S}-{slug}-{k}"
                    k += 1
                os.makedirs(self.archive_dir, exist_ok=True)
                tmp = os.path.join(self.archive_dir, f".imp-{aid}")
                shutil.rmtree(tmp, ignore_errors=True)
                try:
                    for i in infos:
                        if i.is_dir() or i.filename in (ARCHIVE_META, ARCHIVE_EXPORT_MARK):
                            continue
                        if not _map_entry(i.filename.replace("\\", "/").split("/")[0]):
                            continue                  # host keys, OUI lists, logs: not part of a network map
                        dest = os.path.join(tmp, *i.filename.replace("\\", "/").split("/"))
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        with z.open(i) as fi, open(dest, "wb") as fo:
                            shutil.copyfileobj(fi, fo, 1 << 20)
                    os.makedirs(tmp, exist_ok=True)
                    write_json(os.path.join(tmp, ARCHIVE_META), meta, ensure_ascii=False, indent=1)
                    _move(tmp, os.path.join(self.archive_dir, aid))
                except BaseException:
                    shutil.rmtree(tmp, ignore_errors=True)
                    raise
        return dict(meta, id=aid)

    def discard_data(self):
        """Delete the current network map (scan data, device details, history, plan positions) without archiving:
        the plan starts empty. Archives, inventory.yaml (seeds, credentials, settings), trusted host keys and the
        OUI lists stay."""
        import shutil
        with WRITE_LOCK:
            entries = self._data_entries()
            if not entries:
                raise ValueError("There is no scan data to delete.")
            trash = self._trash("discard")
            os.makedirs(trash)
            for e in entries:
                _move(os.path.join(self.data_dir, e), os.path.join(trash, e))
            self._set_opened_from(None)
            shutil.rmtree(trash, ignore_errors=True)
        return {"deleted": len(entries)}

    # settings in inventory.yaml that belong to one network (customer): removed by wipe(settings=True).
    # General settings (workers, timeouts, thresholds, login protection, CML …) stay.
    NETWORK_KEYS = ("seeds", "scope", "mgmt_networks", "scan_mode", "targets", "target_neighbors", "max_hops",
                    "credentials", "jumphost", "wlc", "devices", "skip_hosts", "tiers", "notes", "scan_profiles", "scan_profile")

    def wipe(self, archives=False, host_keys=False, settings=False):
        """Delete all data of the scanned networks, e.g. before handing the tool on: the current network map,
        the log files (yant.log*, session logs) and optionally the archives, the trusted jumphost host keys and the
        network settings in inventory.yaml (seeds, scope, IP list, user names, jumphost, WLC, device entries,
        name patterns). The OUI lists stay. Returns what was deleted."""
        import shutil
        from . import logs as _logs
        names = []
        with WRITE_LOCK:
            try:
                present = set(os.listdir(self.data_dir))
            except FileNotFoundError:
                present = set()
            todo = list(self._data_entries())
            todo += [n for n in sorted(present) if n.startswith("yant.log") or n == "logs"]
            if ARCHIVE_SOURCE in present:
                todo.append(ARCHIVE_SOURCE)
            if archives and ARCHIVE_DIR in present:
                todo.append(ARCHIVE_DIR)
            if host_keys and "known_hosts" in present:
                todo.append("known_hosts")
            todo = list(dict.fromkeys(todo))
            if todo:
                import datetime
                trash = os.path.join(self.data_dir, f".tmp-wipe-{datetime.datetime.now():%Y%m%d%H%M%S%f}")
                os.makedirs(trash)
                _logs.release()             # yant.log is open: close it first (Windows)
                for n in todo:
                    _move(os.path.join(self.data_dir, n), os.path.join(trash, n))
                shutil.rmtree(trash, ignore_errors=True)
                if os.path.exists(trash):   # a sync client may hold a file for a moment: try again once
                    time.sleep(0.5)
                    shutil.rmtree(trash, ignore_errors=True)
                names = todo
            removed = []
            if settings and os.path.exists(self.inventory_path):
                inv = self.inventory()
                removed = [k for k in self.NETWORK_KEYS if k in inv]
                if removed:
                    update_inventory(self.inventory_path, {k: v for k, v in inv.items() if k not in removed})
        if not names and not removed:
            raise ValueError("There is nothing to delete.")
        return {"deleted": names, "settings": removed}

    def inventory(self):
        if not os.path.exists(self.inventory_path):
            return {}
        with open(self.inventory_path, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    def topology(self):
        if not os.path.exists(self.topo_path):
            return None
        with open(self.topo_path, encoding="utf-8") as f:
            return json.load(f)

    @property
    def poe_history_path(self):
        return os.path.join(self.data_dir, "poe_history.json")

    def poe_history(self):
        h = self._read(self.poe_history_path, [])     # damaged (sync conflict …): no history, the map still loads
        return h if isinstance(h, list) else []

    def append_poe_history(self, topo, ts=None):
        import datetime
        snap = {"ts": ts or datetime.datetime.now().isoformat(timespec="seconds"), "switches": {}}
        for n in topo["nodes"]:
            p = n.get("poe") or {}
            if n.get("managed") and p.get("supported"):
                snap["switches"][n["id"]] = {"used": round(sum(m["used"] for m in p["modules"]), 1),
                                             "available": round(sum(m["available"] for m in p["modules"]), 1)}
        if not snap["switches"]:
            return
        hist = self.poe_history()
        hist.append(snap)
        write_json(self.poe_history_path, hist[-500:])

    @property
    def counters_path(self):
        return os.path.join(self.data_dir, "ifcounters_history.json")

    def counters_history(self):
        h = self._read(self.counters_path, [])
        return h if isinstance(h, list) else []

    def append_counters(self, topo):
        """Keep error counters per scan (for 'Δ since last scan'); only the last 10 scans."""
        from .analysis import ERR_KEYS
        snap = {"ts": topo.get("generated"), "counters": {}}
        for n in topo["nodes"]:
            if n.get("managed") and n.get("ifstats"):
                snap["counters"][n["id"]] = {i: {k: c.get(k, 0) for k in ERR_KEYS + ("packets_in", "packets_out")}
                                             for i, c in n["ifstats"].items()}
        hist = [h for h in self.counters_history() if h.get("ts") != snap["ts"]] + [snap]
        write_json(self.counters_path, hist[-10:])

    def prev_counters(self, ts):
        older = [h for h in self.counters_history() if h.get("ts") and ts and h["ts"] < ts]
        return (older[-1]["counters"], older[-1]["ts"]) if older else (None, None)

    def save_topology(self, topo, relayout=True, history=True):
        # one step: histories and layout are read, extended and written – a position saved from the UI at the
        # same time must not be lost
        with WRITE_LOCK:
            self._save_topology(topo, relayout, history)

    def _save_topology(self, topo, relayout, history):
        write_json(self.topo_path, topo, indent=1, ensure_ascii=False)
        if history:          # a re-scan of single devices is not a new data point
            self.append_poe_history(topo)
            self.append_counters(topo)
        if not relayout:
            return
        # Layout: keep known positions, place new devices automatically
        old = self.layout()
        known = {k: v for k, v in old.get("positions", {}).items()}
        from .inference import infer
        from . import endpoints
        topo = endpoints.apply(topo, self.inventory(), self.overrides())      # without PCs, printers … (endpoints.py)
        inf = infer(topo, self.inventory().get("inference") or {}, self.overrides(), self.data_dir)
        ids = {n["id"] for n in topo["nodes"]}
        merged = dict(topo, nodes=topo["nodes"] + [n for n in inf["nodes"] if n["id"] not in ids],
                      links=topo["links"] + inf["links"])
        pos = L.auto_layout(merged, self.inventory(), keep=known)
        new = [k for k in pos if k not in known]
        self.save_layout(dict(old, positions=pos, new=new if known else []))    # keeps routing_pos

    def layout(self):
        if not os.path.exists(self.layout_path):
            return {}
        with open(self.layout_path, encoding="utf-8") as f:
            return json.load(f)

    def save_layout(self, lay):
        write_json(self.layout_path, lay, indent=1)

    @property
    def internet_path(self):
        return os.path.join(self.data_dir, "internet.json")

    def internet(self):
        """Last traceroute and the exits set / removed by hand (internet.py)."""
        st = self._read(self.internet_path, {})
        return st if isinstance(st, dict) else {}

    def save_internet(self, st):
        write_json(self.internet_path, st, indent=1, ensure_ascii=False)

    @property
    def overrides_path(self):
        return os.path.join(self.data_dir, "overrides.json")

    def overrides(self):
        if not os.path.exists(self.overrides_path):
            return {}
        with open(self.overrides_path, encoding="utf-8") as f:
            return json.load(f)

    def set_override(self, node_id, kind):
        with WRITE_LOCK:
            ov = self.overrides()
            if kind in (None, "", "auto"):
                ov.pop(node_id, None)
            else:
                ov[node_id] = kind
            write_json(self.overrides_path, ov, indent=1)

    # ------------------------------------------------------------ Loop events: history and acknowledgements
    @property
    def loop_events_path(self):
        return os.path.join(self.data_dir, "loop_events_history.json")

    @property
    def loop_acks_path(self):
        return os.path.join(self.data_dir, "loop_acks.json")

    def _read(self, path, default):
        if not os.path.exists(path):
            return default
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def _write(self, path, data):
        write_json(path, data, indent=1, ensure_ascii=False)

    def loop_prev_events(self, ts):
        """Events of the previous scan (for the NEW marker) or None if there is none."""
        older = [h for h in self._read(self.loop_events_path, []) if h.get("ts") and ts and h["ts"] < ts]
        return set(older[-1]["events"]) if older else None

    def remember_loop_events(self, ts, events):
        with WRITE_LOCK:
            hist = self._read(self.loop_events_path, [])
            if not ts or any(h.get("ts") == ts for h in hist):
                return
            hist.append({"ts": ts, "events": events})
            self._write(self.loop_events_path, hist[-20:])

    def loop_acks(self):
        return self._read(self.loop_acks_path, {})

    def set_loop_ack(self, key, events):
        with WRITE_LOCK:
            acks = self.loop_acks()
            if events:
                acks[key] = sorted(set(acks.get(key, [])) | set(events))
            else:
                acks.pop(key, None)
            self._write(self.loop_acks_path, acks)

    def state_key(self):
        """Fingerprint of everything full() is made of (files of the data folder and the inventory): changes as
        soon as one of them is written. None: cannot be determined (no caching)."""
        try:
            parts = []
            for path in [self.inventory_path] + sorted(
                    os.path.join(self.data_dir, f) for f in os.listdir(self.data_dir)):
                if os.path.isfile(path) and not os.path.basename(path).startswith(".tmp-"):
                    st = os.stat(path)
                    parts.append((os.path.basename(path), st.st_mtime_ns, st.st_size))
            return tuple(parts)
        except OSError:
            return None

    def full(self):
        """Topology + inferred devices + layout + analysis for the UI and exports."""
        from .inference import infer
        topo = self.topology()
        if topo is None:
            return None
        inv = self.inventory()
        from . import endpoints
        topo = endpoints.apply(topo, inv, self.overrides())      # without PCs, printers, cameras … (endpoints.py)
        inf = infer(topo, inv.get("inference") or {}, self.overrides(), self.data_dir)
        topo.pop("endpoint_known", None)          # only for the inference
        topo.pop("endpoint_ports", None)
        known = {n["id"] for n in topo["nodes"]}
        topo["nodes"] = topo["nodes"] + [n for n in inf["nodes"] if n["id"] not in known]
        topo["links"] = topo["links"] + inf["links"]
        for n in topo["nodes"]:
            if n["id"] in inf["ap_info"]:
                n["ap"] = dict(n.get("ap") or {}, **inf["ap_info"][n["id"]])
                if inf["ap_info"][n["id"]].get("model") and not n.get("platform"):
                    n["platform"] = inf["ap_info"][n["id"]]["model"]
        tinfo = L.tier_info(topo, inv)
        tiers = {i: v["tier"] for i, v in tinfo.items()}
        lay = self.layout()
        pos = lay.get("positions") or {}
        if any(n["id"] not in pos for n in topo["nodes"]):
            with WRITE_LOCK:       # read again under the lock: a position saved meanwhile is kept
                lay = self.layout()
                pos = lay.get("positions") or {}
                if any(n["id"] not in pos for n in topo["nodes"]):
                    pos = L.auto_layout(topo, inv, keep=pos)
                    self.save_layout(dict(lay, positions=pos))
        res = dict(topo)
        res["positions"] = pos
        res["routing_pos"] = lay.get("routing_pos") or {}
        res["alt_layout"] = lay.get("alt") or {}             # Blocks / Tree: what was moved by hand
        res["new_nodes"] = lay.get("new", [])
        res["tiers"] = tiers
        res["tier_info"] = tinfo
        res["two_tier"] = L.two_tier(tinfo)
        res["notes"] = device_notes(inv)
        from . import internet
        res["internet"] = internet.build(topo, self.internet())
        poe = inv.get("poe") or {}
        prev, prev_ts = self.prev_counters(topo.get("generated"))
        res["analysis"] = analyze(topo, tiers, inv.get("tc_warn", 20), poe.get("warn_pct", 80), poe.get("crit_pct", 90),
                                  err_prev=prev, err_cfg=inv.get("errors") or {}, loop_cfg=inv.get("loops") or {},
                                  loop_prev=self.loop_prev_events(topo.get("generated")), loop_acks=self.loop_acks())
        self.remember_loop_events(topo.get("generated"), res["analysis"]["loops"]["events"])
        res["analysis"]["errors"]["prev_ts"] = prev_ts
        res["poe_history"] = self.poe_history()[-100:]
        res["inference"] = {"findings": inf["findings"], "override_types": inf["override_types"]}
        return res
