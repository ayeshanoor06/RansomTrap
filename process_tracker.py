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
        self._denied = {}   # pid -> create_time of processes we may not inspect
        self.last_sample = 0.0
        self.last_duration = 0.0
        self._procs = {}    # pid -> psutil.Process from the last full sweep
        self.last_hot_duration = 0.0
        self.last_hot_count = 0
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
        """One full sweep of every process's write counter (slow on Windows).

        The slow reading happens WITHOUT holding the lock, so the response engine
        is never blocked waiting for a sweep to finish.
        """
        began = time.time()
        reads, procs, denied_seen = [], {}, set()
        for proc in psutil.process_iter():
            pid = proc.pid
            try:
                ctime = proc.create_time()          # cached inside psutil after the first call
            except psutil.Error:
                continue
            if self._denied.get(pid) == ctime:
                denied_seen.add(pid)                # can't inspect it, so can't act on it either
                continue
            try:
                total = _written(proc.io_counters())
            except psutil.AccessDenied:
                self._denied[pid] = ctime
                denied_seen.add(pid)
                continue
            except (psutil.Error, OSError):
                continue                            # process just exited
            stamp = time.time()                     # a sweep is slow, so stamp each read
            known = self._info.get(pid)
            name = known[0] if known and known[1] == ctime else None
            if name is None:
                try:
                    name = proc.name() or "?"
                except psutil.Error:
                    name = "?"
            procs[pid] = proc
            reads.append((pid, name, ctime, stamp, total))

        with self._lock:                            # merging is fast
            live = set()
            for pid, name, ctime, stamp, total in reads:
                known = self._info.get(pid)
                if known is None or known[1] != ctime:      # new process, or PID reused
                    self._hist.pop(pid, None)
                self._info[pid] = (name, ctime)
                live.add(pid)
                dq = self._hist.setdefault(pid, deque())
                dq.append((stamp, total))
                while dq and stamp - dq[0][0] > config.TRACKER_HISTORY_SECONDS:
                    dq.popleft()
            for pid in list(self._hist):
                # keep anything the quick refresh sampled after this sweep began
                if pid not in live and self._hist[pid][-1][0] < began:
                    del self._hist[pid]
                    self._info.pop(pid, None)
                    self._procs.pop(pid, None)
            self._procs.update(procs)
            self._denied = {p: c for p, c in self._denied.items() if p in denied_seen}
        self.last_sample = time.time()
        self.last_duration = self.last_sample - began

    def refresh_hot(self) -> None:
        """Fast re-read of the likeliest culprits only: processes that started recently
        or were writing at the last sweep. A handful of calls instead of a full sweep,
        so the response engine gets fresh numbers in milliseconds."""
        began = time.time()

        # Brand-new processes: listing processes is cheap (~5 ms), and only the few
        # that no sweep has seen yet need their counters read.
        discovered = []
        for proc in psutil.process_iter():
            pid = proc.pid
            if pid in self._hist or pid in self._denied:
                continue
            try:
                ctime = proc.create_time()
            except psutil.Error:
                continue
            try:
                total = _written(proc.io_counters())
            except psutil.AccessDenied:
                self._denied[pid] = ctime
                continue
            except (psutil.Error, OSError):
                continue
            try:
                name = proc.name() or "?"
            except psutil.Error:
                name = "?"
            discovered.append((pid, proc, name, ctime, time.time(), total))
        with self._lock:
            for pid, proc, name, ctime, stamp, total in discovered:
                self._info[pid] = (name, ctime)
                self._hist[pid] = deque([(stamp, total)])
                self._procs[pid] = proc

        with self._lock:
            picked = []
            for pid, dq in self._hist.items():
                proc = self._procs.get(pid)
                if proc is None:
                    continue
                age = began - self._info[pid][1]
                delta = dq[-1][1] - dq[-2][1] if len(dq) >= 2 else 0
                if age <= config.TRACKER_HOT_YOUNG_SECONDS:
                    picked.append((0, age, pid, proc))        # young first, youngest first
                elif delta > 0:
                    picked.append((1, -delta, pid, proc))     # then the biggest recent writers
            picked.sort(key=lambda item: (item[0], item[1]))
            targets = [(pid, proc) for _, _, pid, proc in picked[:config.TRACKER_HOT_MAX]]
        reads = []
        for pid, proc in targets:
            try:
                reads.append((pid, time.time(), _written(proc.io_counters())))
            except (psutil.Error, OSError):
                continue
        with self._lock:
            for pid, stamp, total in reads:
                dq = self._hist.get(pid)
                if dq is not None and stamp >= dq[-1][0]:    # keep timestamps in order
                    dq.append((stamp, total))
        self.last_hot_count = len(targets)
        self.last_hot_duration = time.time() - began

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
                    # No sample from before the window. Two cases:
                    if now - ctime <= config.TRACKER_YOUNG_SECONDS:
                        recent = latest_b           # young process: its counter IS its recent writes
                    else:
                        recent = latest_b - dq[0][1]    # older, first seen late: writes since first seen
                    base_rate, elapsed = 0.0, window
                else:
                    recent = latest_b - old[1]
                    span = old[0] - dq[0][0]
                    base_rate = (old[1] - dq[0][1]) / span if span > 0 else 0.0
                    elapsed = latest_t - old[0]
                score = recent - base_rate * elapsed
                if score > 0:
                    out.append(Candidate(pid, name, int(recent), score))
        return sorted(out, key=lambda c: c.score, reverse=True)
