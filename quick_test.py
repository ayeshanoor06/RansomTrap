"""Quick test helper for Phase 2. Only touches files inside the sandbox folder.

  python quick_test.py setup    create 30 normal text files
  python quick_test.py normal   edit 3 files the way a person would (should NOT alert)
  python quick_test.py attack   overwrite all files with random bytes and rename
                                them to .locked (SHOULD alert)
  python quick_test.py clean    delete the test files

The real, full simulator comes in Phase 4.
"""
import os
import random
import shutil
import sys
import time

import config

TARGET = config.WATCH_DIR / "test_docs"
NUM_FILES = 30
WORDS = ("report invoice meeting budget project client schedule review draft "
         "notes summary quarterly update policy contract proposal agenda").split()


def check_safe() -> None:
    """Refuse to run anywhere outside the sandbox folder."""
    TARGET.resolve().relative_to(config.WATCH_DIR.resolve())


def make_text(size: int = 4096) -> bytes:
    out, length = [], 0
    while length < size:
        w = random.choice(WORDS)
        out.append(w)
        length += len(w) + 1
    return (" ".join(out))[:size].encode()


def files():
    return sorted(TARGET.glob("doc_*"))


def setup() -> None:
    TARGET.mkdir(parents=True, exist_ok=True)
    for i in range(1, NUM_FILES + 1):
        (TARGET / f"doc_{i:02d}.txt").write_bytes(make_text())
    print(f"Created {NUM_FILES} files in {TARGET}")


def normal() -> None:
    for f in files()[:3]:
        with open(f, "ab") as fh:
            fh.write(b"\nA normal edit by a human.")
        print("Edited", f.name)
        time.sleep(1)


def attack() -> None:
    for f in files():
        if f.suffix == ".locked":
            continue
        f.write_bytes(os.urandom(4096))
        f.rename(f.with_name(f.name + ".locked"))
    print("Test attack finished.")


def clean() -> None:
    shutil.rmtree(TARGET, ignore_errors=True)
    print("Cleaned", TARGET)


if __name__ == "__main__":
    check_safe()
    actions = {"setup": setup, "normal": normal, "attack": attack, "clean": clean}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        print(__doc__)
        sys.exit(1)
    actions[sys.argv[1]]()
