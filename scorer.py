"""RansomTrap threat scorer.

Signals (CANARY, BURST, ENTROPY_JUMP, HIGH_ENTROPY_NEW) each carry points.
The score is the sum of points seen in the last SCORE_WINDOW_SECONDS, with a
per-signal cap. Levels:  normal < WATCH < SUSPICIOUS < CRITICAL.
CRITICAL starts the response engine.

Why scoring: any single signal has innocent explanations (a backup tool touching
a canary, a zip extraction producing high-entropy files). Several different
signals together are far harder to explain away.
"""
import threading
import time
from collections import Counter, deque
from datetime import datetime

import config


class ThreatScorer:
    def __init__(self, on_critical, on_level_change=None):
        self.on_critical = on_critical      # called with a reason string at CRITICAL
        self.on_level_change = on_level_change   # called as (level, score, breakdown)
        self.level = "normal"
        self.score = 0
        self._events = deque()              # (monotonic time, signal name, points)
        self._lock = threading.Lock()

    def add(self, name: str, detail: str = "") -> int:
        points = config.SCORE_WEIGHTS.get(name, 0)
        if not points:
            return self.score
        now = time.monotonic()
        with self._lock:
            self._events.append((now, name, points))
            cutoff = now - config.SCORE_WINDOW_SECONDS
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()
            score, breakdown = self._compute()
            level = self._level_for(score)
            changed = level != self.level
            self.level, self.score = level, score
        if changed and level != "normal":
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            print(f"[{ts}] ## THREAT    {level.upper()}  score {score}/"
                  f"{config.SCORE_RESPONSE_THRESHOLD}  ({breakdown})", flush=True)
        if changed and level != "normal" and self.on_level_change:
            self.on_level_change(level, score, breakdown)
        if level == "critical":
            self.on_critical(f"threat score {score}: {breakdown}")
        return score

    def snapshot(self):
        """(score, level, breakdown) right now, after old signals have expired."""
        now = time.monotonic()
        with self._lock:
            cutoff = now - config.SCORE_WINDOW_SECONDS
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()
            score, breakdown = self._compute()
            self.score, self.level = score, self._level_for(score)
            return score, self.level, breakdown

    def current_level(self) -> str:
        """The level right now, after old signals have expired."""
        return self.snapshot()[1]

    def _compute(self):
        totals, counts = Counter(), Counter()
        for _, name, pts in self._events:
            totals[name] += pts
            counts[name] += 1
        score = sum(min(t, config.SCORE_CAPS.get(n, t)) for n, t in totals.items())
        breakdown = ", ".join(f"{n} x{counts[n]}" for n in totals)
        return score, breakdown

    @staticmethod
    def _level_for(score: int) -> str:
        if score >= config.SCORE_RESPONSE_THRESHOLD:
            return "critical"
        if score >= config.SCORE_LEVEL_SUSPICIOUS:
            return "suspicious"
        if score >= config.SCORE_LEVEL_WATCH:
            return "watch"
        return "normal"
