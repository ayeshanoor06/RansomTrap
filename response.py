"""RansomTrap response engine: find the suspect, then alert / suspend / kill.

Modes:
  alert    only report the suspect
  suspend  freeze the suspect (reversible) and wait for the user: k = kill, r = resume
  kill     terminate the suspect and its children immediately
Suspending first means a false positive costs nothing.
"""
import os
import threading
import time
from datetime import datetime

import psutil

import config
from process_tracker import ProcessTracker


def rlog(msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] >> RESPONSE  {msg}", flush=True)


class Responder:
    def __init__(self, tracker: ProcessTracker, mode: str):
        self.tracker = tracker
        self.mode = mode
        self.suspended = []                 # psutil.Process objects we froze
        self._lock = threading.Lock()
        self._active = False
        self._next_ok = 0.0
        # Never touch ourselves or anything that launched us (terminal, editor).
        self.protected = {os.getpid()}
        try:
            self.protected.update(p.pid for p in psutil.Process().parents())
        except psutil.Error:
            pass

    # ---------- entry point (called from the watcher thread) ----------
    def trigger(self, reason: str) -> None:
        with self._lock:
            if self._active or time.time() < self._next_ok:
                return
            self._active = True
        threading.Thread(target=self._handle, args=(reason,), daemon=True).start()

    # ---------- internals ----------
    def _is_protected(self, c) -> bool:
        return (c.pid <= 4 or c.pid in self.protected
                or c.name.lower() in config.PROTECTED_PROCESSES)

    def _finish(self, cooldown: float = None) -> None:
        with self._lock:
            self._active = False
            self._next_ok = time.time() + (config.RESPONSE_COOLDOWN_SECONDS
                                           if cooldown is None else cooldown)

    def _handle(self, reason: str) -> None:
        rlog(f"Incident ({reason}). Looking for the responsible process...")
        deadline = time.time() + config.RESPONSE_IDENTIFY_TIMEOUT
        suspect, seen = None, []
        while time.time() < deadline and suspect is None:
            self.tracker.sample()
            seen = self.tracker.candidates(config.RESPONSE_WINDOW_SECONDS)
            for c in seen:
                if not self._is_protected(c) and c.score >= config.RESPONSE_MIN_WRITE_BYTES:
                    suspect = c
                    break
            if suspect is None:
                time.sleep(0.15)

        if suspect is None:
            rlog("No suspect identified (nothing above the threshold, or only protected processes).")
            if seen:
                rlog("Top writers: " + ", ".join(
                    f"{c.name}({c.pid}) {c.written // 1024}KB" for c in seen[:3]))
            self._finish()
            return

        rlog(f"SUSPECT {suspect.name}  PID {suspect.pid}  "
             f"wrote {suspect.written / 1024:.0f} KB in {config.RESPONSE_WINDOW_SECONDS:.0f}s")

        if self.mode == "alert":
            rlog("Alert-only mode: no action taken.")
            self._finish()
        elif self.mode == "kill":
            self._kill(self._tree(suspect.pid))
            self._finish()
        else:  # suspend
            procs = self._tree(suspect.pid)
            for p in procs:
                try:
                    p.suspend()
                    self.suspended.append(p)
                except psutil.Error as e:
                    rlog(f"Could not suspend PID {p.pid}: {e}")
            if self.suspended:
                rlog(f"SUSPENDED {len(self.suspended)} process(es). "
                     f"Type  k + Enter  to KILL them,  r + Enter  to RESUME them.")
            else:
                self._finish()

    def _tree(self, pid: int) -> list:
        try:
            proc = psutil.Process(pid)
            return [p for p in [proc] + proc.children(recursive=True)
                    if p.pid not in self.protected]
        except psutil.Error:
            return []

    def _kill(self, procs: list) -> None:
        for p in reversed(procs):            # children first
            try:
                name = p.name()
                p.kill()
                rlog(f"KILLED {name} PID {p.pid}")
            except psutil.Error as e:
                rlog(f"Could not kill PID {p.pid}: {e}")
        psutil.wait_procs(procs, timeout=3)

    # ---------- user commands ----------
    def kill_suspended(self) -> None:
        if not self.suspended:
            print("Nothing is suspended.")
            return
        procs, self.suspended = self.suspended, []
        self._kill(procs)
        self._finish()

    def resume_all(self) -> None:
        if not self.suspended:
            return
        for p in self.suspended:
            try:
                p.resume()
                rlog(f"RESUMED PID {p.pid}")
            except psutil.Error as e:
                rlog(f"Could not resume PID {p.pid}: {e}")
        self.suspended = []
        self._finish()
