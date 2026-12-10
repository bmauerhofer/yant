"""Log files: data/yant.log (application log) and data/logs/sessions/<ip>.log (Netmiko session log per device).

Size limits: yant.log rotates at 5 MB (3 old files kept), a session log at 2 MB (1 old file kept), and all session
logs together stay under 100 MB (the oldest files are deleted first). Passwords and the enable secret are masked by
Netmiko itself (********)."""
import datetime
import io
import logging
import logging.handlers
import os
import re
import zipfile

LOG_FILE = "yant.log"
LOG_MAX, LOG_BACKUPS = 5 * 1024 * 1024, 3
SESSION_DIR = os.path.join("logs", "sessions")
SESSION_MAX, SESSION_TOTAL = 2 * 1024 * 1024, 100 * 1024 * 1024

_handler = None


def setup(data_dir, verbose=False):
    """Application log to data/yant.log (INFO, with -v DEBUG). The console keeps its own level."""
    global _handler
    root = logging.getLogger()
    console = [h for h in root.handlers if isinstance(h, logging.StreamHandler)
               and not isinstance(h, logging.FileHandler)]
    for h in console:                       # console: as before (warnings; everything with -v)
        if h.level == logging.NOTSET:
            h.setLevel(root.level)
    path = os.path.abspath(os.path.join(data_dir, LOG_FILE))
    if _handler is not None:
        if _handler.baseFilename == path:
            return path
        root.removeHandler(_handler)
        _handler.close()
    try:
        os.makedirs(data_dir, exist_ok=True)
        _handler = logging.handlers.RotatingFileHandler(path, maxBytes=LOG_MAX, backupCount=LOG_BACKUPS,
                                                        encoding="utf-8", delay=True)
    except OSError:
        _handler = None
        return None
    _handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root.addHandler(_handler)
    root.setLevel(min(root.level or logging.WARNING, _handler.level))
    for noisy in ("paramiko", "netmiko", "urllib3"):      # their INFO/DEBUG lines would fill the file
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbose else logging.WARNING)
    return path


def release():
    """Close data/yant.log (it reopens at the next log line), so that it can be deleted – on Windows an open file
    cannot be removed."""
    if _handler is not None:
        _handler.acquire()
        try:
            if _handler.stream:
                _handler.stream.close()
                _handler.stream = None
        finally:
            _handler.release()


def session_dir(data_dir):
    return os.path.join(data_dir, SESSION_DIR)


def _safe(host):
    return re.sub(r"[^\w.-]", "_", str(host)) or "device"


def session_log(log_dir, host):
    """Path of the session log of one device, ready for Netmiko (append mode). Rotates a file that grew too large
    and writes a header line, so that several logins (one scan after the other) can be told apart."""
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, _safe(host) + ".log")
    try:
        if os.path.getsize(path) > SESSION_MAX:
            os.replace(path, path + ".1")
    except OSError:
        pass
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"\n===== {datetime.datetime.now():%Y-%m-%d %H:%M:%S}  login to {host} =====\n")
    return path


def prune_sessions(log_dir, limit=SESSION_TOTAL):
    """Delete the oldest session logs until all of them together are smaller than 'limit'. Returns the number
    of deleted files."""
    try:
        files = [os.path.join(log_dir, n) for n in os.listdir(log_dir)]
    except OSError:
        return 0
    stats = []
    for p in files:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if os.path.isfile(p):
            stats.append((st.st_mtime, st.st_size, p))
    total, n = sum(s for _, s, _ in stats), 0
    for _, size, p in sorted(stats):
        if total <= limit:
            break
        try:
            os.remove(p)
            total -= size
            n += 1
        except OSError:
            pass
    return n


def files(data_dir):
    """All log files: [(path, name in the zip)]."""
    out = []
    base = os.path.join(data_dir, LOG_FILE)
    for p in [base] + [f"{base}.{i}" for i in range(1, LOG_BACKUPS + 1)]:
        if os.path.isfile(p):
            out.append((p, os.path.basename(p)))
    sd = session_dir(data_dir)
    try:
        names = sorted(os.listdir(sd))
    except OSError:
        names = []
    for n in names:
        p = os.path.join(sd, n)
        if os.path.isfile(p):
            out.append((p, "sessions/" + n))
    return out


def zip_bytes(data_dir, about=None):
    """All logs as a zip (in memory). 'about' (text) is added as about.txt: version, Python, system."""
    if _handler is not None:
        try:
            _handler.flush()
        except Exception:
            pass
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if about:
            z.writestr("about.txt", about)
        for p, name in files(data_dir):
            try:
                z.write(p, name)
            except OSError:
                pass        # rotated away in the meantime
    return buf.getvalue()
