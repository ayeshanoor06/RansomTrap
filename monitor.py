"""RansomTrap - Phase 9: watcher + analyzer + canaries + scoring + response + vault + dashboard.

Run:  python monitor.py [--mode alert|suspend|kill]
Stop: Ctrl+C (or type q + Enter)
"""
import argparse
import os
import threading
import time
import webbrowser
from datetime import datetime

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import config
from alerts import make_alerter
from analyzer import Analyzer, print_signal
from canary import CanaryManager
from dashboard import Dashboard, NullDashboard
from process_tracker import ProcessTracker
from response import Responder
from scorer import ThreatScorer
from vault import NullVault, Vault


DASH = NullDashboard()          # replaced in main() when the dashboard is on


def lag_note(path: str) -> str:
    """How long ago the file was last written. A big number means events arrive late."""
    try:
        lag = time.time() - os.stat(path).st_mtime
    except OSError:
        return ""
    return f"   [lag {lag:.2f}s]" if lag > 0.25 else ""


def log(kind: str, detail: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] {kind:<9} {detail}", flush=True)
    DASH.file(kind, detail.split("   [lag")[0])


class RansomTrapHandler(FileSystemEventHandler):
    def __init__(self, analyzer: Analyzer, canary: CanaryManager, vault):
        self.analyzer = analyzer
        self.canary = canary
        self.vault = vault

    def on_created(self, event):
        if event.is_directory:
            self.canary.deploy_in(event.src_path)    # protect new folders too
            return
        log("CREATED", event.src_path + lag_note(event.src_path))
        if self.canary.is_canary(event.src_path):
            self.canary.on_event("created", event.src_path)
            return
        self.vault.note(event.src_path)
        self.analyzer.on_created(event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        log("MODIFIED", event.src_path)
        if self.canary.is_canary(event.src_path):
            self.canary.on_event("modified", event.src_path)
            return
        self.vault.note(event.src_path)
        self.analyzer.on_modified(event.src_path)

    def on_deleted(self, event):
        if event.is_directory:
            return
        log("DELETED", event.src_path)
        if self.canary.is_canary(event.src_path):
            self.canary.on_event("deleted", event.src_path)
            return
        self.analyzer.on_deleted(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        log("RENAMED", f"{event.src_path}  ->  {event.dest_path}")
        if self.canary.is_canary(event.src_path):
            self.canary.on_event("moved", event.src_path)
            return
        self.vault.note(event.dest_path)
        self.analyzer.on_moved(event.src_path, event.dest_path)


def make_router(scorer: ThreatScorer):
    """Print every signal and feed it to the threat scorer."""
    def route(name: str, detail: str) -> None:
        print_signal(name, detail)
        DASH.signal(name, detail)         # before the scorer, so the incident exists first
        scorer.add(name, detail)
    return route


def command_loop(responder: Responder) -> None:
    while True:
        try:
            cmd = input().strip().lower()
        except EOFError:
            while True:
                time.sleep(1)
        if cmd == "k":
            names = responder.suspended_summary()
            if not names:
                print("Nothing is suspended.")
                continue
            print("About to KILL: " + ", ".join(names))
            try:
                answer = input("Type y to confirm: ").strip().lower()
            except EOFError:
                answer = "n"
            if answer == "y":
                responder.kill_suspended()
            else:
                print("Cancelled. They stay suspended (r = resume).")
        elif cmd == "r":
            responder.resume_all()
        elif cmd == "q":
            return


def stop_observer(observer) -> None:
    """watchdog's stop() can block on Windows until another file event arrives,
    so give it a few seconds and then carry on exiting."""
    def _stop():
        observer.stop()
        observer.join()
    worker = threading.Thread(target=_stop, daemon=True)
    worker.start()
    worker.join(timeout=3)


def settle_suspended(responder: Responder) -> None:
    """On exit, never silently release a frozen process: ask what to do with it."""
    names = responder.suspended_summary()
    if not names:
        return
    print("\nStill suspended: " + ", ".join(names))
    print("WARNING: resuming lets that process keep running.")
    try:
        answer = input("Kill them (k) or resume them (r)? [r]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = "r"
    if answer == "k":
        responder.kill_suspended()
    else:
        responder.resume_all()


def main() -> None:
    global DASH
    ap = argparse.ArgumentParser(description="RansomTrap monitor")
    ap.add_argument("--mode", choices=["alert", "suspend", "kill"], default=config.RESPONSE_MODE)
    ap.add_argument("--no-tracker", action="store_true",
                    help="diagnostic: turn process sampling off (no response possible)")
    ap.add_argument("--no-vault", action="store_true", help="do not keep vault copies")
    ap.add_argument("--threshold", type=int, help="override SCORE_RESPONSE_THRESHOLD for this run")
    ap.add_argument("--canaries", type=int, help="decoy files per folder for this run (1 to 6)")
    ap.add_argument("--no-alerts", action="store_true", help="do not send phone alerts")
    ap.add_argument("--no-dashboard", action="store_true", help="do not start the live dashboard")
    ap.add_argument("--dashboard-port", type=int, help="first port to try (default from config.py)")
    ap.add_argument("--open-dashboard", action="store_true", help="open the dashboard in your browser")
    args = ap.parse_args()
    if args.threshold:
        config.SCORE_RESPONSE_THRESHOLD = args.threshold
    if args.canaries:
        config.CANARY_NAMES = config.ALL_CANARY_NAMES[:max(1, min(args.canaries, 6))]

    config.WATCH_DIR.mkdir(parents=True, exist_ok=True)

    tracker = ProcessTracker()
    if not args.no_tracker:
        tracker.start()
    alerter = make_alerter(disabled=args.no_alerts)
    if args.no_dashboard or not config.DASHBOARD_ENABLED:
        DASH = NullDashboard()
    else:
        DASH = Dashboard(args.mode, args.dashboard_port)
    responder = Responder(tracker, args.mode, notify=alerter.notify,
                          on_state=lambda state, **info: DASH.response(state, **info))
    if args.no_tracker:
        on_critical = lambda reason: print(f">> CRITICAL ({reason}); response disabled by --no-tracker")
    else:
        on_critical = responder.trigger
    def level_changed(level, score, breakdown):
        alerter.on_level(level, score, breakdown)
        DASH.level_changed(level, score, breakdown)

    scorer = ThreatScorer(on_critical=on_critical, on_level_change=level_changed)
    route = make_router(scorer)

    canary = CanaryManager(on_signal=route)
    placed = canary.deploy(config.WATCH_DIR)     # before the observer starts
    canary.start_polling()                       # fast path, independent of file events
    analyzer = Analyzer(on_signal=route)
    responder.attach_analyzer(analyzer)
    known = analyzer.scan_existing(config.WATCH_DIR)

    if config.VAULT_ENABLED and not args.no_vault:
        vault = Vault(config.WATCH_DIR, config.VAULT_DIR, level_fn=scorer.current_level)
        copied = vault.snapshot()
        vault.start()
    else:
        vault, copied = NullVault(), 0

    protected = sum(1 for path in analyzer.baseline if os.path.basename(path) not in config.ALL_CANARY_NAMES)
    DASH.attach(scorer=scorer, vault=vault, alert_names=alerter.channel_names, protected_files=protected)
    try:
        dashboard_url = DASH.start()
    except OSError as err:
        print(f"Dashboard could not start: {err}")
        DASH, dashboard_url = NullDashboard(), ""

    observer = Observer()
    observer.schedule(RansomTrapHandler(analyzer, canary, vault), str(config.WATCH_DIR), recursive=True)
    observer.start()
    print(f"RansomTrap watching: {config.WATCH_DIR}")
    print(f"Response mode: {args.mode}")
    print(f"Response threshold: {config.SCORE_RESPONSE_THRESHOLD}")
    print(f"Decoys per folder: {len(config.CANARY_NAMES)}")
    if args.no_tracker:
        print("DIAGNOSTIC: process sampling is OFF, so nothing can be suspended or killed.")
    print(f"Canary files in place: {placed}")
    print(f"Baseline recorded for {known} existing file(s).")
    if copied < 0:
        print("VAULT: the folder already contains .locked files, so no snapshot was taken.")
        print("       Run  python vault.py restore  first, then start the monitor again.")
    elif copied:
        print(f"Vault: {copied} file(s) copied to {config.VAULT_DIR}")
    if dashboard_url:
        print(f"Dashboard: {dashboard_url}   (open it in your browser)")
        if args.open_dashboard:
            webbrowser.open(dashboard_url)
    print("Commands: k = kill suspended | r = resume suspended | q = quit. Ctrl+C also stops.\n")
    alerter.startup(args.mode, config.WATCH_DIR, len(config.CANARY_NAMES), config.SCORE_RESPONSE_THRESHOLD)

    try:
        command_loop(responder)
    except KeyboardInterrupt:
        pass
    finally:
        print("\nStopping...")
        settle_suspended(responder)
        alerter.shutdown()
        alerter.close()
        DASH.stop()
        canary.stop_polling()
        vault.stop()
        tracker.stop()
        stop_observer(observer)


if __name__ == "__main__":
    main()
