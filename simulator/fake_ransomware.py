"""RansomTrap test simulator. NOT real malware.

Safety design:
  * Only works inside the sandbox folder (config.WATCH_DIR), which must be named
    'RansomTrapTest' and contain a marker file created by 'setup'.
  * Fully reversible: files are encrypted with a key saved in simulator/sim.key
    and 'restore' decrypts them again.
  * No persistence, no network, no spreading, no hiding from anything.

Usage (from the project folder, venv active):
  python simulator/fake_ransomware.py setup      create sample files
  python simulator/fake_ransomware.py attack     encrypt them  (--style replace|inplace, --delay 0.05, --order alphabetical|random)
  python simulator/fake_ransomware.py restore    decrypt them back
  python simulator/fake_ransomware.py reset      delete the whole sandbox
Stop monitor.py before 'restore' and 'reset'.
"""
import argparse
import os
import random
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config  # noqa: E402
from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

SANDBOX = config.WATCH_DIR
MARKER = SANDBOX / "SANDBOX_OK.txt"
KEY_FILE = Path(__file__).resolve().parent / "sim.key"
LOCKED = ".locked"
WORDS = ("report invoice meeting budget project client schedule review draft "
         "notes summary quarterly update policy contract proposal agenda").split()


# ---------------- safety ----------------
def require_sandbox(need_marker: bool = True) -> None:
    if SANDBOX.name != "RansomTrapTest":
        sys.exit("Refusing: the sandbox folder must be named 'RansomTrapTest'.")
    if need_marker and not MARKER.exists():
        sys.exit("Refusing: sandbox marker missing. Run 'setup' first.")


def inside_sandbox(path: Path) -> bool:
    try:
        path.resolve().relative_to(SANDBOX.resolve())
        return True
    except ValueError:
        return False


def load_aes() -> AESGCM:
    if not KEY_FILE.exists():
        KEY_FILE.write_bytes(AESGCM.generate_key(bit_length=256))
    return AESGCM(KEY_FILE.read_bytes())


# ---------------- sample data ----------------
def make_text(size: int = 4096) -> bytes:
    out, length = [], 0
    while length < size:
        w = random.choice(WORDS)
        out.append(w)
        length += len(w) + 1
    return (" ".join(out))[:size].encode()


def setup() -> None:
    require_sandbox(need_marker=False)
    SANDBOX.mkdir(parents=True, exist_ok=True)
    MARKER.write_text("RansomTrap test sandbox. Safe to delete.\n")
    total = 0
    for folder, count in {"docs": 15, "finance": 12}.items():
        (SANDBOX / folder).mkdir(exist_ok=True)
        for i in range(1, count + 1):
            (SANDBOX / folder / f"{folder}_{i:02d}.txt").write_bytes(make_text())
            total += 1
    (SANDBOX / "photos").mkdir(exist_ok=True)
    for i in range(1, 9):   # already high-entropy, like real photos
        (SANDBOX / "photos" / f"img_{i:02d}.jpg").write_bytes(os.urandom(8192))
        total += 1
    for i in range(1, 3):   # fake archives
        (SANDBOX / "finance" / f"archive_{i}.zip").write_bytes(os.urandom(8192))
        total += 1
    print(f"Sandbox ready: {total} sample files in {SANDBOX}")


# ---------------- attack ----------------
def victims():
    for root, dirs, files in os.walk(SANDBOX):      # alphabetical, like many families
        dirs.sort()
        for name in sorted(files):
            p = Path(root) / name
            if name == MARKER.name or name.endswith(LOCKED) or p.is_symlink():
                continue
            if inside_sandbox(p):
                yield p


def encrypt_replace(aes: AESGCM, path: Path) -> None:
    """Write a new .locked file, then delete the original."""
    nonce = os.urandom(12)
    blob = nonce + aes.encrypt(nonce, path.read_bytes(), None)
    Path(str(path) + LOCKED).write_bytes(blob)
    path.unlink()


def encrypt_inplace(aes: AESGCM, path: Path) -> None:
    """Overwrite the file with ciphertext, then rename it to .locked."""
    nonce = os.urandom(12)
    blob = nonce + aes.encrypt(nonce, path.read_bytes(), None)
    with open(path, "r+b") as fh:
        fh.write(blob)
        fh.truncate()
    path.rename(Path(str(path) + LOCKED))


def attack(style: str, delay: float, order: str = "alphabetical") -> None:
    require_sandbox()
    aes = load_aes()
    action = encrypt_replace if style == "replace" else encrypt_inplace
    files = list(victims())
    if order == "random":
        random.shuffle(files)        # canaries are no longer hit first
    print(f"[simulator] PID {os.getpid()} | style={style} | order={order} | {len(files)} files")
    start = time.time()
    for n, f in enumerate(files, 1):
        action(aes, f)
        time.sleep(delay)
    print(f"[simulator] done: {len(files)} files in {time.time() - start:.1f}s")


# ---------------- restore / reset ----------------
def restore() -> None:
    require_sandbox()
    aes = load_aes()
    restored = skipped = 0
    for root, _dirs, files in os.walk(SANDBOX):
        for name in sorted(files):
            if not name.endswith(LOCKED):
                continue
            p = Path(root) / name
            if not inside_sandbox(p):
                continue
            blob = p.read_bytes()
            try:
                plain = aes.decrypt(blob[:12], blob[12:], None)
            except InvalidTag:
                skipped += 1     # not made by this simulator (e.g. quick_test.py)
                continue
            (p.with_name(name[: -len(LOCKED)])).write_bytes(plain)
            p.unlink()
            restored += 1
    print(f"Restored {restored} file(s), skipped {skipped}.")


def reset() -> None:
    if not SANDBOX.exists():
        print("Nothing to reset: the sandbox does not exist yet.")
        return
    require_sandbox()
    shutil.rmtree(SANDBOX, ignore_errors=True)
    print("Sandbox removed. Run 'setup' to recreate it.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="RansomTrap sandbox-only test simulator")
    ap.add_argument("action", choices=["setup", "attack", "restore", "reset"])
    ap.add_argument("--style", choices=["replace", "inplace"], default="replace")
    ap.add_argument("--delay", type=float, default=0.05, help="seconds between files")
    ap.add_argument("--order", choices=["alphabetical", "random"], default="alphabetical")
    a = ap.parse_args()
    if a.action == "setup":
        setup()
    elif a.action == "attack":
        attack(a.style, a.delay, a.order)
    elif a.action == "restore":
        restore()
    else:
        reset()
