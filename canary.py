"""RansomTrap canary (decoy) files.

Hidden bait files are placed in every protected folder. No legitimate
program or person has a reason to modify, rename or delete them, so any
such event is a very strong ransomware signal.

Limits: watchdog reports writes, renames and deletes, but NOT plain reads.
"""
import hashlib
import os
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
            return                                   # already in place and intact
        if path.exists():
            _set_attr(path, FILE_ATTRIBUTE_NORMAL)   # hidden files can't be overwritten
        path.write_bytes(data)
        if config.CANARY_HIDDEN:
            _set_attr(path, FILE_ATTRIBUTE_HIDDEN)

    # ---------- detection ----------
    def is_canary(self, path: str) -> bool:
        return str(path) in self.expected

    def on_event(self, kind: str, path: str) -> None:
        """kind: created | modified | deleted | moved (path = the canary's path)."""
        key = str(path)
        if key not in self.expected or key in self.tripped:
            return
        if time.monotonic() < self._quiet_until.get(key, 0.0):
            return                                   # our own write

        if kind in ("created", "modified"):
            current = _sha256(key)
            if current is None or current == self.expected[key]:
                return                               # unreadable or unchanged: harmless touch
        self.tripped.add(key)
        self.on_signal("CANARY", f"{kind.upper()} {key}")
