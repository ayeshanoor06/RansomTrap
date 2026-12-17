"""RansomTrap live dashboard: local, read-only, standard library only.

The monitor starts this server inside its own process. Open the printed address in
a browser. It shows the threat score, an incident timeline (files encrypted over
time, ending at the freeze), the frozen process, the decoys that were touched, and
two feeds: what RansomTrap did, and raw file activity.

Safety:
  * it listens on 127.0.0.1 only, so other computers cannot connect;
  * it is read-only: there are no buttons that kill, resume or restore anything;
  * requests whose Host header is not 127.0.0.1 or localhost are refused, which
    stops a malicious web page from reading it through DNS rebinding;
  * it never shows secrets (alert tokens and passwords are not passed to it).
"""
import json
import os
import queue
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import config

PAGE = Path(__file__).with_name("dashboard.html")
TONE_FOR_SIGNAL = {"CANARY": "alarm", "BURST": "warn", "ENTROPY_JUMP": "warn", "HIGH_ENTROPY_NEW": "warn"}


class Dashboard:
    def __init__(self, mode: str, port: int = None):
        self.mode = mode
        self.base_port = port or config.DASHBOARD_PORT
        self.port = None
        self.started = time.time()
        self.scorer = None
        self.vault = None
        self.alert_names = []
        self.protected_files = 0
        self.score, self.level, self.breakdown = 0, "normal", ""
        self.actions = deque(maxlen=120)         # what RansomTrap did
        self.files = deque(maxlen=150)           # raw file activity
        self.incident = None                     # the current or most recent incident
        self.process = None                      # the suspect, if any
        self._file_times = []                    # when each encrypted file was changed
        self._paths = set()
        self._decoys = set()
        self._last_signal = 0.0
        self._next_id = 1
        self._subs = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._server = None

    # ---------------------------------------------------------------- wiring
    def attach(self, scorer=None, vault=None, alert_names=None, protected_files=None) -> None:
        self.scorer = scorer
        self.vault = vault
        self.alert_names = list(alert_names or [])
        if protected_files is not None:
            self.protected_files = protected_files

    def start(self) -> str:
        last_error = None
        for port in range(self.base_port, self.base_port + 10):
            try:
                self._server = ThreadingHTTPServer(("127.0.0.1", port), self._make_handler())
                self.port = port
                break
            except OSError as err:
                last_error = err
        if self._server is None:
            raise OSError(f"no free port from {self.base_port} to {self.base_port + 9}: {last_error}")
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        threading.Thread(target=self._ticker, daemon=True).start()
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self._stop.set()
        if self._server:
            threading.Thread(target=self._server.shutdown, daemon=True).start()

    # ---------------------------------------------------------------- what the monitor reports
    def file(self, kind: str, path: str) -> None:
        self._emit("files", "dim", f"{kind.capitalize():<8} {self._rel(path)}")

    def signal(self, name: str, detail: str) -> None:
        weight = config.SCORE_WEIGHTS.get(name, 0)
        now = time.time()
        path = detail
        if name == "CANARY":
            what, _, path = detail.partition(" ")
            self._emit("actions", "alarm", f"Decoy file {what.lower()}: {self._rel(path)}")
        elif name == "BURST":
            self._emit("actions", "warn", detail[0].upper() + detail[1:])
        else:
            path = detail.rsplit("  ", 1)[0]
            label = "Existing file turned into random data" if name == "ENTROPY_JUMP" else "New random-looking file"
            self._emit("files", "warn", f"{label}: {self._rel(path)}")
        if not weight:
            return
        with self._lock:
            if self._needs_new_incident(now):
                self._start_incident(now)
            self._last_signal = now
            self._grow_start(now)
            if name == "CANARY":
                self._decoys.add(path)
            elif name in ("ENTROPY_JUMP", "HIGH_ENTROPY_NEW"):
                if not os.path.basename(path).startswith("!_") and path not in self._paths:   # decoys start with !_
                    self._paths.add(path)
                    when = self._mtime(path, now)       # the file's real time, not when we heard of it
                    self._file_times.append(when)
                    self._grow_start(when)

    def response(self, state: str, **info) -> None:
        now = time.time()
        name, pid = info.get("name", "?"), info.get("pid")
        who = f"{name} (PID {pid})" if pid else name
        texts = {
            "suspect": ("warn", f"Suspect found: {who}. It wrote {info.get('written_kb', '?')} KB while the "
                                f"folder changed {info.get('folder_kb', '?')} KB (match {info.get('ratio', '?')})."),
            "frozen": ("ice", f"Process frozen: {info.get('who') or who}."),
            "killed": ("ice", f"Process killed: {info.get('who') or who}."),
            "resumed": ("dim", "The frozen process was resumed."),
            "refused": ("warn", f"{name} has {info.get('related', '?')} related processes, so nothing was stopped."),
            "unmatched": ("warn", "No process matched the file activity, so nothing was stopped."),
            "alert_only": ("warn", "Alert-only mode: the suspect was reported and nothing was stopped."),
        }
        tone, text = texts.get(state, ("dim", state))
        with self._lock:
            if self.incident is None:
                self._start_incident(now)
            if state == "suspect" or (state in ("frozen", "killed") and not self.process):
                self.process = {"name": name, "pid": pid, "exe": info.get("exe"), "parent": info.get("parent"),
                                "written_kb": info.get("written_kb"), "folder_kb": info.get("folder_kb"),
                                "ratio": info.get("ratio"), "status": "suspect"}
            if self.process and state in ("frozen", "killed", "resumed", "refused", "unmatched", "alert_only"):
                self.process["status"] = state
            inc = self.incident
            if state in ("frozen", "killed"):
                inc["status"], inc["frozen_at"] = state, inc.get("frozen_at") or now
                inc["end"] = inc["frozen_at"]
            elif state == "resumed":
                inc["status"] = "resumed"
            elif state in ("refused", "unmatched", "alert_only"):
                inc["status"], inc["end"] = "unresolved", now
        self._emit("actions", tone, text)

    # ---------------------------------------------------------------- incident bookkeeping (lock held)
    def _needs_new_incident(self, now: float) -> bool:
        return self.incident is None or (self.incident["status"] != "active" and now - self._last_signal > 60) \
            or (self.incident["status"] == "active" and now - self._last_signal > 120)

    def _start_incident(self, now: float) -> None:
        self.incident = {"start": now, "end": None, "status": "active", "critical_at": None, "frozen_at": None}
        self._file_times, self._paths, self._decoys, self.process = [], set(), set(), None

    def _grow_start(self, when: float) -> None:
        if self.incident and when < self.incident["start"]:
            self.incident["start"] = when

    @staticmethod
    def _mtime(path: str, fallback: float) -> float:
        try:
            return min(os.stat(path).st_mtime, fallback)
        except OSError:
            return fallback

    # ---------------------------------------------------------------- state
    def _rel(self, path: str) -> str:
        try:
            return str(Path(path).relative_to(config.WATCH_DIR))
        except ValueError:
            return str(path)

    def level_changed(self, level: str, score: int, breakdown: str) -> None:
        """Called by the threat scorer at the exact moment the level rises."""
        now = time.time()
        words = {"watch": "watch", "suspicious": "suspicious", "critical": "critical"}
        tone = {"watch": "warn", "suspicious": "warn", "critical": "alarm"}.get(level, "dim")
        with self._lock:
            if self.incident is None:
                self._start_incident(now)
            if level == "critical" and not self.incident["critical_at"]:
                self.incident["critical_at"] = now
        self._emit("actions", tone, f"Threat level is now {words.get(level, level)} "
                                    f"(score {score}/{config.SCORE_RESPONSE_THRESHOLD}).")

    def _snapshot_threat(self) -> None:
        if self.scorer is None:
            return
        score, level, breakdown = self.scorer.snapshot()
        if level == "normal" and self.level != "normal":
            self._emit("actions", "dim", "Threat level is calm again.")
        self.score, self.level, self.breakdown = score, level, breakdown

    def state(self) -> dict:
        with self._lock:
            incident = dict(self.incident) if self.incident else None
            if incident:
                incident["file_times"] = sorted(self._file_times)[-500:]
                incident["decoys"] = len(self._decoys)
            process = dict(self.process) if self.process else None
        vault_files = len(getattr(self.vault, "index", {}) or {})
        return {
            "now": time.time(),
            "monitor": {"mode": self.mode, "threshold": config.SCORE_RESPONSE_THRESHOLD,
                        "decoys_per_folder": len(config.CANARY_NAMES), "watch_dir": str(config.WATCH_DIR),
                        "alerts": self.alert_names, "protected_files": self.protected_files,
                        "vault_files": vault_files, "started": self.started,
                        "levels": [config.SCORE_LEVEL_WATCH, config.SCORE_LEVEL_SUSPICIOUS]},
            "threat": {"score": self.score, "level": self.level, "breakdown": self.breakdown},
            "incident": incident, "process": process,
        }

    # ---------------------------------------------------------------- live updates
    def _emit(self, lane: str, tone: str, text: str) -> None:
        with self._lock:
            event = {"id": self._next_id, "t": time.time(), "tone": tone, "text": text}
            self._next_id += 1
            (self.actions if lane == "actions" else self.files).append(event)
            subs = list(self._subs)
        self._send(subs, {"type": "event", "lane": lane, "event": event})

    def _send(self, subs, message: dict) -> None:
        raw = json.dumps(message)
        for sub in subs:
            try:
                sub.put_nowait(raw)
            except queue.Full:
                pass                              # a stuck browser tab must never slow the monitor

    def _ticker(self) -> None:
        while not self._stop.wait(0.5):
            self._snapshot_threat()
            with self._lock:
                if self.incident and self.incident["status"] == "active" and self._last_signal \
                        and time.time() - self._last_signal > 15 and self.level == "normal":
                    self.incident["status"], self.incident["end"] = "ended", self._last_signal
                subs = list(self._subs)
            if subs:
                self._send(subs, {"type": "state", "state": self.state()})

    def _hello(self) -> str:
        with self._lock:
            actions, files = list(self.actions), list(self.files)
        return json.dumps({"type": "hello", "state": self.state(), "actions": actions, "files": files})

    # ---------------------------------------------------------------- HTTP
    def _make_handler(self):
        dash = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _host_ok(self) -> bool:
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
                return host in ("127.0.0.1", "localhost", "::1")

            def _reply(self, code: int, body: bytes, kind: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                                 "connect-src 'self'; img-src 'self' data:")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if not self._host_ok():
                    return self._reply(403, b"Forbidden", "text/plain")
                path = self.path.split("?", 1)[0]
                if path == "/":
                    try:
                        return self._reply(200, PAGE.read_bytes(), "text/html; charset=utf-8")
                    except OSError:
                        return self._reply(500, b"dashboard.html is missing next to dashboard.py", "text/plain")
                if path == "/state.json":
                    return self._reply(200, json.dumps(dash.state()).encode(), "application/json")
                if path == "/events":
                    return self._stream()
                self._reply(404, b"Not found", "text/plain")

            def _stream(self) -> None:
                sub = queue.Queue(maxsize=500)
                with dash._lock:
                    dash._subs.add(sub)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(f"data: {dash._hello()}\n\n".encode())
                    self.wfile.flush()
                    while not dash._stop.is_set():
                        try:
                            self.wfile.write(f"data: {sub.get(timeout=10)}\n\n".encode())
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                except (OSError, ValueError):
                    pass                          # the browser tab was closed
                finally:
                    with dash._lock:
                        dash._subs.discard(sub)

        return Handler


class NullDashboard:
    """Used with --no-dashboard."""
    port = None
    def attach(self, *a, **k): pass
    def start(self): return ""
    def stop(self): pass
    def file(self, *a, **k): pass
    def signal(self, *a, **k): pass
    def response(self, *a, **k): pass
    def level_changed(self, *a, **k): pass
