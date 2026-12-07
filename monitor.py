"""RansomTrap - Phase 1: folder watcher."""
import time
from datetime import datetime
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

# Sandbox folder. Never point this at your real documents while testing.
WATCH_DIR = Path(r"C:\RansomTrapTest")


def log(kind: str, detail: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] {kind:<9} {detail}", flush=True)


class EventLogger(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            log("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            log("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            log("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            log("RENAMED", f"{event.src_path}  ->  {event.dest_path}")


def main() -> None:
    WATCH_DIR.mkdir(parents=True, exist_ok=True)

    observer = Observer()
    observer.schedule(EventLogger(), str(WATCH_DIR), recursive=True)
    observer.start()
    print(f"RansomTrap watching: {WATCH_DIR}")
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