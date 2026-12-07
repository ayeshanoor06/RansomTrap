"""RansomTrap - Phase 2: folder watcher + analyzer.

Run:  python monitor.py
Stop: Ctrl+C
"""
import time
from datetime import datetime

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import config
from analyzer import Analyzer


def log(kind: str, detail: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] {kind:<9} {detail}", flush=True)


class RansomTrapHandler(FileSystemEventHandler):
    def __init__(self, analyzer: Analyzer):
        self.analyzer = analyzer

    def on_created(self, event):
        if not event.is_directory:
            log("CREATED", event.src_path)
            self.analyzer.on_created(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            log("MODIFIED", event.src_path)
            self.analyzer.on_modified(event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            log("DELETED", event.src_path)
            self.analyzer.on_deleted(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            log("RENAMED", f"{event.src_path}  ->  {event.dest_path}")
            self.analyzer.on_moved(event.src_path, event.dest_path)


def main() -> None:
    config.WATCH_DIR.mkdir(parents=True, exist_ok=True)

    analyzer = Analyzer()
    known = analyzer.scan_existing(config.WATCH_DIR)

    observer = Observer()
    observer.schedule(RansomTrapHandler(analyzer), str(config.WATCH_DIR), recursive=True)
    observer.start()
    print(f"RansomTrap watching: {config.WATCH_DIR}")
    print(f"Baseline recorded for {known} existing file(s).")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        observer.stop()
        observer.join()


if __name__ == "__main__":
    main()
