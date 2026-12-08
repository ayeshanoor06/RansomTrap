"""RansomTrap process tracker: heuristic attribution of file activity.

watchdog says WHICH file changed but not WHICH process changed it. As a
workaround we sample every process's cumulative write counter several times a
second. When an incident starts, the process whose recent writes most exceed
its own normal rate is the prime suspect. New processes have no normal rate,
so a freshly started encryptor stands out.

Limits: this is a heuristic. A noisy legitimate process can be mis-ranked, and
a process that stays below its own history can hide. Sysmon or ETW would give
exact attribution (future work).
"""
import threading
import time
from collections import deque
from dataclasses import dataclass

import psutil

import config


@dataclass
class Candidate:
    pid: int
    name: str
    written: int     # bytes written inside the recent window
    score: float     # written minus what this process normally writes


def _written(io) -> int:
    # Windows exposes write_bytes; Linux (used for testing) exposes write_chars.
    return getattr(io, "write_chars", io.write_bytes)


class ProcessTracker:
    def __init__(self):
        self._hist = {}     # pid -> deque[(time, cumulative bytes written)]
        self._info = {}     # pid -> (name, create_time)
        self._lock = threading.Lock()
        self._stop = threading.Event()

    def start(self) -> None:
        self.sample()
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(config.TRACKER_INTERVAL_SECONDS):
            self.sample()

    def sample(self) -> None:
        now = time.time()
        live = set()
        with self._lock:
            for proc in psutil.process_iter(["pid", "name", "create_time"]):
                pid = proc.info["pid"]
                try:
                    total = _written(proc.io_counters())
                except (psutil.Error, OSError):
                    continue        # no permission or process just exited
                ctime = proc.info.get("create_time") or 0.0
                if pid in self._info and self._info[pid][1] != ctime:
                    self._hist.pop(pid, None)       # PID was reused by a new process
                self._info[pid] = (proc.info.get("name") or "?", ctime)
                live.add(pid)
                dq = self._hist.setdefault(pid, deque())
                dq.append((now, total))
                while dq and now - dq[0][0] > config.TRACKER_HISTORY_SECONDS:
                    dq.popleft()
            for pid in list(self._hist):
                if pid not in live:
                    del self._hist[pid]
                    self._info.pop(pid, None)

    def candidates(self, window: float) -> list:
        """Processes ranked by how far recent writes exceed their normal rate."""
        now = time.time()
        cutoff = now - window
        out = []
        with self._lock:
            for pid, dq in self._hist.items():
                name, ctime = self._info[pid]
                latest_t, latest_b = dq[-1]
                old = None
                for t, b in dq:
                    if t <= cutoff:
                        old = (t, b)
                    else:
                        break
                if old is None:
                    if ctime < cutoff:
                        continue                    # old process, no history: can't judge
                    recent, base_rate, elapsed = latest_b, 0.0, window   # brand new process
                else:
                    recent = latest_b - old[1]
                    span = old[0] - dq[0][0]
                    base_rate = (old[1] - dq[0][1]) / span if span > 0 else 0.0
                    elapsed = latest_t - old[0]
                score = recent - base_rate * elapsed
                if score > 0:
                    out.append(Candidate(pid, name, int(recent), score))
        return sorted(out, key=lambda c: c.score, reverse=True)
