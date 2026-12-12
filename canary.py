"""RansomTrap canary (decoy) files.

Hidden bait files are placed in every protected folder. No legitimate
program or person has a reason to modify, rename or delete them, so any
such event is a very strong ransomware signal.

Limits: watchdog reports writes, renames and deletes, but NOT plain reads.
"""
import hashlib
import os
import threading
import time
from pathlib import Path

import config
from analyzer import print_signal

FILE_ATTRIBUTE_HIDDEN = 0x02
FILE_ATTRIBUTE_NORMAL = 0x80


def _set_attr(path: Path, attr: int) -> None:
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), attr)


def canary_content(name: str) -> bytes:
    """Deterministic fake content, so we can tell if a canary was changed."""
    lines = [f"CONFIDENTIAL - {name}", "Do not share. Internal use only.", ""]
    for i in range(1, 61):
        lines.append(f"Record {i:03d}: account placeholder, reference code {i * 7919 % 10007:05d}, status pending review")
    return "\n".join(lines).encode()


def _sha256(path) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


class CanaryManager:
    def __init__(self, on_signal=print_signal):
        self.on_signal = on_signal
        self.expected = {}       # path -> sha256 of the original content
        self.tripped = set()     # canaries already alerted on (alert once each)
        self._quiet_until = {}   # path -> monotonic time
        self._stat = {}          # path -> (size, mtime_ns) when last known good
        self._lock = threading.Lock()
        self._poll_stop = threading.Event()

    # ---------- deployment ----------
    def deploy(self, root) -> int:
        """Place canaries in root and every existing subfolder. Returns count."""
        root = Path(root)
        folders = [root] + [d for d in root.rglob("*") if d.is_dir()]
        return sum(self.deploy_in(f) for f in folders)

    def deploy_in(self, folder) -> int:
        for name in config.CANARY_NAMES:
            self._ensure(Path(folder) / name)
        return len(config.CANARY_NAMES)

    def _ensure(self, path: Path) -> None:
        data = canary_content(path.name)
        digest = hashlib.sha256(data).hexdigest()
        key = str(path)
        self.expected[key] = digest
        self.tripped.discard(key)
        self._quiet_until[key] = time.monotonic() + config.CANARY_QUIET_SECONDS

        if path.exists() and _sha256(path) == digest:
            if config.CANARY_HIDDEN:
                _set_attr(path, FILE_ATTRIBUTE_HIDDEN)
            self._remember_stat(path)
            return                                   # already in place and intact
        if path.exists():
            _set_attr(path, FILE_ATTRIBUTE_NORMAL)   # hidden files can't be overwritten
        path.write_bytes(data)
        if config.CANARY_HIDDEN:
            _set_attr(path, FILE_ATTRIBUTE_HIDDEN)
        self._remember_stat(path)

    def _remember_stat(self, path: Path) -> None:
        try:
            st = path.stat()
            self._stat[str(path)] = (st.st_size, st.st_mtime_ns)
        except OSError:
            pass

    # ---------- detection ----------
    def is_canary(self, path: str) -> bool:
        return str(path) in self.expected

    def on_event(self, kind: str, path: str) -> None:
        """kind: created | modified | deleted | moved | missing (path = the canary's path)."""
        key = str(path)
        with self._lock:                             # watcher thread and poller both call this
            if key not in self.expected or key in self.tripped:
                return
            if time.monotonic() < self._quiet_until.get(key, 0.0):
                return                               # our own write
            if kind in ("created", "modified"):
                current = _sha256(key)
                if current is None or current == self.expected[key]:
                    return                           # unreadable or unchanged: harmless touch
            self.tripped.add(key)
        self.on_signal("CANARY", f"{kind.upper()} {key}")

    # ---------- fast path: poll the canaries directly ----------
    # Windows delivers file-change notifications in lumps about a second apart,
    # but checking whether a file still exists is immediate. Eight canaries
    # checked every 50 ms costs almost nothing.
    def poll_once(self) -> None:
        for key in list(self.expected):
            if key in self.tripped:
                continue
            try:
                st = os.stat(key)
            except OSError:
                self.on_event("missing", key)        # deleted or renamed away
                continue
            stamp = (st.st_size, st.st_mtime_ns)
            if stamp != self._stat.get(key):
                self.on_event("modified", key)       # compares the hash itself
                if key not in self.tripped:
                    self._stat[key] = stamp          # harmless touch: remember it

    def start_polling(self, interval: float = None) -> None:
        interval = interval or config.CANARY_POLL_SECONDS
        self._poll_stop.clear()

        def loop():
            while not self._poll_stop.wait(interval):
                self.poll_once()
        threading.Thread(target=loop, daemon=True).start()

    def stop_polling(self) -> None:
        self._poll_stop.set()
