"""RansomTrap - Phase 5: watcher + analyzer + canaries + process response.

Run:  python monitor.py [--mode alert|suspend|kill]
Stop: Ctrl+C (or type q + Enter)
"""
import argparse
import time
from datetime import datetime

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import config
from analyzer import Analyzer, print_signal
from canary import CanaryManager
from process_tracker import ProcessTracker
from response import Responder


def log(kind: str, detail: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] {kind:<9} {detail}", flush=True)


class RansomTrapHandler(FileSystemEventHandler):
    def __init__(self, analyzer: Analyzer, canary: CanaryManager):
        self.analyzer = analyzer
        self.canary = canary

    def on_created(self, event):
        if event.is_directory:
            self.canary.deploy_in(event.src_path)    # protect new folders too
            return
        log("CREATED", event.src_path)
        if self.canary.is_canary(event.src_path):
            self.canary.on_event("created", event.src_path)
            return
        self.analyzer.on_created(event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        log("MODIFIED", event.src_path)
        if self.canary.is_canary(event.src_path):
            self.canary.on_event("modified", event.src_path)
            return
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
        self.analyzer.on_moved(event.src_path, event.dest_path)


def make_router(responder: Responder):
    """Print every signal; start the response for the trigger signals."""
    def route(name: str, detail: str) -> None:
        print_signal(name, detail)
        if name in config.RESPONSE_TRIGGERS:
            responder.trigger(f"{name}: {detail}")
    return route


def command_loop(responder: Responder) -> None:
    while True:
        try:
            cmd = input().strip().lower()
        except EOFError:
            while True:
                time.sleep(1)
        if cmd == "k":
            responder.kill_suspended()
        elif cmd == "r":
            responder.resume_all()
        elif cmd == "q":
            return


def main() -> None:
    ap = argparse.ArgumentParser(description="RansomTrap monitor")
    ap.add_argument("--mode", choices=["alert", "suspend", "kill"], default=config.RESPONSE_MODE)
    args = ap.parse_args()

    config.WATCH_DIR.mkdir(parents=True, exist_ok=True)

    tracker = ProcessTracker()
    tracker.start()
    responder = Responder(tracker, args.mode)
    route = make_router(responder)

    canary = CanaryManager(on_signal=route)
    placed = canary.deploy(config.WATCH_DIR)     # before the observer starts
    analyzer = Analyzer(on_signal=route)
    known = analyzer.scan_existing(config.WATCH_DIR)

    observer = Observer()
    observer.schedule(RansomTrapHandler(analyzer, canary), str(config.WATCH_DIR), recursive=True)
    observer.start()
    print(f"RansomTrap watching: {config.WATCH_DIR}")
    print(f"Response mode: {args.mode}")
    print(f"Canary files in place: {placed}")
    print(f"Baseline recorded for {known} existing file(s).")
    print("Commands: k = kill suspended | r = resume suspended | q = quit. Ctrl+C also stops.\n")

    try:
        command_loop(responder)
    except KeyboardInterrupt:
        pass
    finally:
        print("\nStopping...")
        responder.resume_all()                   # never leave a process frozen
        tracker.stop()
        observer.stop()
        observer.join()


if __name__ == "__main__":
    main()
