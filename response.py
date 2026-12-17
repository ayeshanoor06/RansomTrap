"""RansomTrap response engine: find the suspect, then alert / suspend / kill.

Attribution = volume matching. While an incident is running, the files in the
protected folder grow by some number of bytes. The real culprit must have WRITTEN
about that many bytes. A loud but unrelated program (browser, updater) writes a
very different amount and is left alone. If nothing matches well enough, the
engine takes no action: a missed response is better than freezing the wrong app.

Modes:
  alert    only report the suspect
  suspend  freeze the suspect (reversible) and wait: k = kill, r = resume
  kill     terminate the suspect and its children immediately
"""
import math
import os
import threading
import time
from datetime import datetime

import psutil

import config
from analyzer import scan_recent_bytes
from process_tracker import ProcessTracker


def rlog(msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] >> RESPONSE  {msg}", flush=True)


class Responder:
    def __init__(self, tracker: ProcessTracker, mode: str, notify=None, on_state=None):
        self.tracker = tracker
        self.mode = mode
        self.notify = notify or (lambda text: None)      # phone alert hook
        self.on_state = on_state or (lambda state, **info: None)   # dashboard hook
        self.analyzer = None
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

    def _state(self, state: str, **info) -> None:
        try:
            self.on_state(state, **info)
        except Exception:
            pass                              # the dashboard must never break the response

    @staticmethod
    def _exe(pid: int):
        try:
            return psutil.Process(pid).exe()
        except psutil.Error:
            return None

    @staticmethod
    def _parent_text(pid: int):
        try:
            parent = psutil.Process(pid).parent()
            return f"{parent.name()} (PID {parent.pid})" if parent else None
        except psutil.Error:
            return None

    def attach_analyzer(self, analyzer) -> None:
        self.analyzer = analyzer

    # ---------- entry point (called from the watcher thread) ----------
    def trigger(self, reason: str) -> None:
        with self._lock:
            if self._active or time.time() < self._next_ok:
                return
            self._active = True
        threading.Thread(target=self._handle, args=(reason,), daemon=True).start()

    # ---------- attribution ----------
    def _is_protected(self, c) -> bool:
        name = c.name.lower()
        return (c.pid <= 4 or c.pid in self.protected
                or name in config.PROTECTED_PROCESSES
                or name in config.DEMO_SAFE_PROCESSES)

    @staticmethod
    def _describe(pid: int) -> str:
        try:
            p = psutil.Process(pid)
            parent = p.parent()
            cmd = " ".join(p.cmdline())[:110]
            return (f"exe: {p.exe()} | cmd: {cmd} | "
                    f"parent: {parent.name() if parent else '?'} ({p.ppid()})")
        except psutil.Error:
            return "(details unavailable)"

    def _log_writers(self, seen: list, expected: int) -> None:
        rlog(f"Folder changed {expected // 1024} KB in the last "
             f"{config.RESPONSE_WINDOW_SECONDS:.0f}s | full sweep ~"
             f"{self.tracker.last_duration * 1000:.0f} ms, quick refresh ~"
             f"{self.tracker.last_hot_duration * 1000:.0f} ms "
             f"({self.tracker.last_hot_count} processes) | top writers:")
        for c in seen[:5]:
            ratio = c.written / expected if expected else 0.0
            tag = "  (protected)" if self._is_protected(c) else ""
            rlog(f"    {c.name:<22} PID {c.pid:<6} wrote {c.written // 1024:>5} KB   "
                 f"ratio {ratio:4.2f}{tag}")

    def suspended_summary(self) -> list:
        out = []
        for p in self.suspended:
            try:
                out.append(f"{p.name()} (PID {p.pid})")
            except psutil.Error:
                out.append(f"PID {p.pid}")
        return out

    @staticmethod
    def _pick(eligible: list, expected: int):
        """The candidate whose written volume is closest to the folder's changed volume."""
        if expected < config.RESPONSE_MIN_WRITE_BYTES:
            return None                     # not enough evidence in the folder yet
        best, best_err = None, float("inf")
        for c in eligible:
            ratio = c.written / expected
            if config.RESPONSE_MATCH_MIN_RATIO <= ratio <= config.RESPONSE_MATCH_MAX_RATIO:
                err = abs(math.log(ratio))
                if err < best_err:
                    best, best_err = c, err
        return best

    def _finish(self, cooldown: float = None) -> None:
        with self._lock:
            self._active = False
            self._next_ok = time.time() + (config.RESPONSE_COOLDOWN_SECONDS
                                           if cooldown is None else cooldown)

    # ---------- incident handling ----------
    def _handle(self, reason: str) -> None:
        rlog(f"Incident ({reason}). Looking for the responsible process...")
        window = config.RESPONSE_WINDOW_SECONDS
        deadline = time.time() + config.RESPONSE_IDENTIFY_TIMEOUT
        suspect, seen, expected = None, [], 0
        while time.time() < deadline and suspect is None:
            self.tracker.refresh_hot()
            seen = self.tracker.candidates(window)
            expected = scan_recent_bytes(config.WATCH_DIR, window)
            eligible = [c for c in seen
                        if not self._is_protected(c) and c.score >= config.RESPONSE_MIN_WRITE_BYTES]
            suspect = self._pick(eligible, expected)
            if suspect is None:
                time.sleep(0.15)

        self._log_writers(seen, expected)
        if suspect is None:
            rlog("LOW CONFIDENCE: no process matches the file activity, so NO ACTION was taken.")
            self.notify("\u26A0\uFE0F Critical threat, but no process matched the file activity.\nNO ACTION was taken. Check the PC now.")
            self._state("unmatched")
            self._finish()
            return

        rlog(f"SUSPECT {suspect.name}  PID {suspect.pid}: wrote {suspect.written / 1024:.0f} KB, "
             f"folder changed {expected / 1024:.0f} KB (match {suspect.written / expected:.2f})")

        rlog("    " + self._describe(suspect.pid))
        who = f"{suspect.name} (PID {suspect.pid})"
        self._state("suspect", name=suspect.name, pid=suspect.pid, written_kb=suspect.written // 1024,
                    folder_kb=expected // 1024, ratio=f"{suspect.written / expected:.2f}",
                    exe=self._exe(suspect.pid), parent=self._parent_text(suspect.pid))
        detail = (f"Wrote {suspect.written // 1024} KB; the folder changed {expected // 1024} KB "
                  f"(match {suspect.written / expected:.2f})\n{self._describe(suspect.pid)[:160]}")

        tree = self._tree(suspect.pid)
        if self.mode == "alert":
            rlog("Alert-only mode: no action taken.")
            self.notify(f"\U0001F50E Suspect found (alert-only mode, NO action taken)\n{who}\n{detail}")
            self._state("alert_only", name=suspect.name, pid=suspect.pid)
            self._finish()
        elif len(tree) > config.RESPONSE_MAX_TREE_PROCESSES:
            rlog(f"REFUSED: {suspect.name} has {len(tree)} related processes "
                 f"(browser/editor-like). NO ACTION was taken.")
            self.notify(f"\u26A0\uFE0F Suspect {who} has {len(tree)} related processes "
                        f"(browser/editor-like). NO ACTION was taken. Check the PC.")
            self._state("refused", name=suspect.name, pid=suspect.pid, related=len(tree))
            self._finish()
        elif self.mode == "kill":
            killed = self._kill(tree)
            self.notify(f"\u2620\uFE0F KILLED: {', '.join(killed) or who}\n{detail}")
            self._state("killed", name=suspect.name, pid=suspect.pid, who=', '.join(killed) or who)
            self._finish()
        else:  # suspend
            for p in tree:
                try:
                    p.suspend()
                    self.suspended.append(p)
                except psutil.Error as e:
                    rlog(f"Could not suspend PID {p.pid}: {e}")
            if self.suspended:
                rlog("SUSPENDED: " + ", ".join(self.suspended_summary()))
                rlog("Type  k + Enter  to KILL them (asks to confirm),  r + Enter  to RESUME them.")
                self.notify(f"\U0001F6D1 FROZEN: {', '.join(self.suspended_summary())}\n{detail}\n"
                            f"On the PC: type k then y to kill it, or r to resume it.")
                self._state("frozen", name=suspect.name, pid=suspect.pid, who=', '.join(self.suspended_summary()))
            else:
                self._finish()

    def _tree(self, pid: int) -> list:
        try:
            proc = psutil.Process(pid)
            return [p for p in [proc] + proc.children(recursive=True)
                    if p.pid not in self.protected]
        except psutil.Error:
            return []

    def _kill(self, procs: list) -> list:
        killed = []
        for p in reversed(procs):            # children first
            try:
                name = p.name()
                p.kill()
                killed.append(f"{name} (PID {p.pid})")
                rlog(f"KILLED {name} PID {p.pid}")
            except psutil.Error as e:
                rlog(f"Could not kill PID {p.pid}: {e}")
        psutil.wait_procs(procs, timeout=3)
        return killed

    # ---------- user commands ----------
    def kill_suspended(self) -> None:
        if not self.suspended:
            print("Nothing is suspended.")
            return
        procs, self.suspended = self.suspended, []
        killed = self._kill(procs)
        self.notify(f"\u2620\uFE0F KILLED on your command: {', '.join(killed)}")
        self._state("killed", who=', '.join(killed))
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
        self.notify("\u25B6\uFE0F Suspended process(es) were resumed.")
        self._state("resumed")
        self._finish()
