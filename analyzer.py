"""RansomTrap analyzer: turns raw file events into suspicious signals.

Two signals so far:
  BURST         many different files touched within a short window
  ENTROPY_JUMP  an existing file suddenly became high-entropy

In Phase 6 these signals will feed a scoring engine instead of printing.
"""
import os
import time
from collections import deque
from datetime import datetime
from pathlib import Path

import config
from entropy import file_entropy


def print_signal(name: str, detail: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] !! {name:<16} {detail}", flush=True)


def scan_recent_bytes(root, window: float) -> int:
    """Bytes in files under `root` modified within the last `window` seconds.

    Reads file timestamps directly, so unlike the event stream it cannot fall
    behind when the monitor is busy. Fine for a sandbox folder; a very large
    protected tree would need an index instead of a full scan.
    """
    cutoff = time.time() - window
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            try:
                st = os.stat(os.path.join(dirpath, name))
            except OSError:
                continue
            if st.st_mtime >= cutoff:
                total += st.st_size
    return total


class Analyzer:
    def __init__(self, on_signal=print_signal):
        self.on_signal = on_signal
        self.baseline = {}          # path -> last known entropy
        self.activity = deque()     # (timestamp, path) inside the burst window
        self.sizes = {}             # path -> last seen size in bytes
        self._last_burst = float("-inf")

    # ---------- startup ----------
    def scan_existing(self, root) -> int:
        """Record entropy of files already present so we can spot changes later."""
        count = 0
        for p in Path(root).rglob("*"):
            if p.is_file():
                result = file_entropy(p, config.ENTROPY_SAMPLE_BYTES)
                if result and result[1] >= config.ENTROPY_MIN_BYTES:
                    self.baseline[str(p)] = result[0]
                    count += 1
        return count

    # ---------- event hooks (called by monitor.py) ----------
    def on_created(self, path: str) -> None:
        self._track(path)

    def on_modified(self, path: str) -> None:
        self._track(path)
        self._check_entropy(path)

    def on_moved(self, src: str, dest: str) -> None:
        old = self.baseline.pop(src, None)
        if old is not None:
            self.baseline[dest] = old      # keep history across renames
        # A rename is the same file, not a new one, so don't count it twice.
        self.activity = deque((t, dest if p == src else p) for t, p in self.activity)
        self._track(dest)
        self._check_entropy(dest)

    def on_deleted(self, path: str) -> None:
        self.baseline.pop(path, None)
        self.sizes.pop(path, None)

    def recent_changed_bytes(self, window: float) -> int:
        """Total size of the distinct files created/changed in the last `window` seconds.

        The responder compares this with what each process wrote, to tell the real
        culprit from a merely noisy program."""
        cutoff = time.monotonic() - window
        snapshot = list(self.activity)   # copy, because the watcher thread keeps appending
        unique = {p for t, p in snapshot if t >= cutoff}
        return sum(self.sizes.get(p, 0) for p in unique)

    # ---------- detection logic ----------
    def _track(self, path: str) -> None:
        now = time.monotonic()
        self.activity.append((now, path))
        try:
            self.sizes[path] = os.path.getsize(path)
        except OSError:
            pass                  # already renamed or deleted
        cutoff = now - config.BURST_WINDOW_SECONDS
        while self.activity and self.activity[0][0] < cutoff:
            self.activity.popleft()

        # Windows fires several events per save, so count unique files.
        unique = {p for _, p in self.activity}
        if (len(unique) >= config.BURST_THRESHOLD
                and now - self._last_burst >= config.BURST_COOLDOWN_SECONDS):
            self._last_burst = now
            self.on_signal(
                "BURST",
                f"{len(unique)} files changed in {config.BURST_WINDOW_SECONDS:.0f}s",
            )

    def _check_entropy(self, path: str) -> None:
        result = file_entropy(path, config.ENTROPY_SAMPLE_BYTES)
        if result is None:
            return
        now_entropy, nbytes = result
        if nbytes < config.ENTROPY_MIN_BYTES:
            return

        before = self.baseline.get(path)
        self.baseline[path] = now_entropy
        if before is None:
            # No history for this path. Some ransomware writes a NEW encrypted copy
            # and deletes the original, so a high-entropy newcomer is suspicious.
            # Weaker signal: downloaded .zip/.jpg files look the same.
            if now_entropy >= config.ENTROPY_HIGH:
                self.on_signal("HIGH_ENTROPY_NEW", f"{path}  {now_entropy:.2f}")
            return

        # Requiring a jump (not just a high value) avoids flagging files that
        # were already compressed, such as .zip, .jpg and .docx.
        if (now_entropy >= config.ENTROPY_HIGH
                and now_entropy - before >= config.ENTROPY_JUMP):
            self.on_signal(
                "ENTROPY_JUMP",
                f"{path}  {before:.2f} -> {now_entropy:.2f}",
            )
