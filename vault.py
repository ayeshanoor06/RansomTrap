"""RansomTrap shadow vault: clean copies of protected files, kept outside the folder.

Detection is never instant, so some files are encrypted before the process is
frozen. The vault turns "files lost" into "files restored".

How the vault avoids being poisoned with encrypted data:
  * every change is HELD for VAULT_HOLD_SECONDS before it is copied in;
  * if the threat level rises above normal during that time, held changes are
    discarded and the vault freezes for VAULT_FREEZE_SECONDS;
  * a file that is low-entropy in the vault is never overwritten by a
    high-entropy version of itself;
  * files ending in .locked are never copied.

Limits (state these in your report):
  * the vault is on the same disk and under the same user, so ransomware that
    knew about it could encrypt it too; a real product keeps it off-device or
    write-protected;
  * the startup snapshot assumes the folder is clean when the monitor starts;
  * a same-name overwrite of an already high-entropy file (photo, zip) looks like
    an edit, so use  restore --force  for those.

Usage:
  python vault.py status
  python vault.py verify             compare the folder with the vault, byte for byte
  python vault.py restore            put back files that were encrypted or removed
  python vault.py restore --force    put back EVERY vaulted file that differs
"""
import argparse
import glob
import hashlib
import json
import shutil
import threading
import time
from pathlib import Path

import config
from entropy import file_entropy


class NullVault:
    """Stand-in when the vault is switched off."""
    def snapshot(self): return 0
    def note(self, path): pass
    def start(self): pass
    def stop(self): pass


class Vault:
    def __init__(self, root, vault_dir, level_fn=lambda: "normal"):
        self.root = Path(root)
        self.dir = Path(vault_dir)
        self.level_fn = level_fn
        try:
            self.dir.resolve().relative_to(self.root.resolve())
        except ValueError:
            pass
        else:
            raise ValueError("The vault must be outside the protected folder.")
        self.dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.dir / "index.json"
        self.index = self._load()
        self.pending = {}                    # relative path -> time of its latest change
        self.frozen_until = 0.0
        self._lock = threading.Lock()
        self._stop = threading.Event()

    # ---------- index ----------
    def _load(self) -> dict:
        try:
            return json.loads(self.index_path.read_text())
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.index))
        tmp.replace(self.index_path)

    @staticmethod
    def _skip(rel: Path) -> bool:
        return (rel.name in config.ALL_CANARY_NAMES or rel.name in config.IGNORED_FILES
                or rel.name.endswith(".locked"))

    def _copy(self, rel) -> None:
        src, dst = self.root / rel, self.dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        data = dst.read_bytes()
        ent = file_entropy(dst, config.ENTROPY_SAMPLE_BYTES)
        self.index[str(rel)] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "entropy": ent[0] if ent and ent[1] >= config.ENTROPY_MIN_BYTES else None,
            "size": len(data),
            "saved": time.time(),
        }

    # ---------- startup snapshot ----------
    def snapshot(self) -> int:
        """Make the vault match the folder as it is now. Returns the file count,
        or -1 if the folder already contains .locked files (restore first)."""
        for p in self.root.rglob("*.locked"):
            if p.name[: -len(".locked")] not in config.ALL_CANARY_NAMES:   # decoy leftovers are harmless
                return -1
        current = set()
        for p in self.root.rglob("*"):
            if p.is_file():
                rel = p.relative_to(self.root)
                if not self._skip(rel):
                    self._copy(rel)
                    current.add(str(rel))
        for rel in [r for r in self.index if r not in current]:      # files that no longer exist
            (self.dir / rel).unlink(missing_ok=True)
            del self.index[rel]
        self._save()
        return len(current)

    # ---------- live updates (held, then committed) ----------
    def note(self, path: str) -> None:
        """Called for every created, modified or renamed file."""
        try:
            rel = Path(path).relative_to(self.root)
        except ValueError:
            return
        if self._skip(rel):
            return
        with self._lock:
            if self.level_fn() != "normal":
                self._freeze()
            elif time.monotonic() >= self.frozen_until:
                self.pending[str(rel)] = time.monotonic()

    def _freeze(self) -> None:
        self.pending.clear()
        self.frozen_until = time.monotonic() + config.VAULT_FREEZE_SECONDS

    def commit_due(self) -> int:
        now = time.monotonic()
        with self._lock:
            if self.level_fn() != "normal":
                self._freeze()
                return 0
            if now < self.frozen_until:
                self.pending.clear()
                return 0
            due = [r for r, t in self.pending.items() if now - t >= config.VAULT_HOLD_SECONDS]
            for r in due:
                del self.pending[r]
        done = 0
        for rel in due:
            src = self.root / rel
            if not src.is_file():
                continue
            cur, old = file_entropy(src, config.ENTROPY_SAMPLE_BYTES), self.index.get(rel)
            if (cur and cur[1] >= config.ENTROPY_MIN_BYTES and old and old["entropy"] is not None
                    and cur[0] >= config.ENTROPY_HIGH and old["entropy"] < config.ENTROPY_HIGH):
                continue                      # a plain file turned random: do not vault that
            self._copy(rel)
            done += 1
        if done:
            self._save()
        return done

    def start(self) -> None:
        def loop():
            while not self._stop.wait(1.0):
                self.commit_due()
        threading.Thread(target=loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    # ---------- verify ----------
    def verify(self):
        """Compare every vaulted file with the protected folder by SHA-256.
        Returns (identical, missing, different) lists of relative paths."""
        identical, missing, different = [], [], []
        for rel, meta in sorted(self.index.items()):
            target = self.root / rel
            if not target.is_file():
                missing.append(rel)
            elif hashlib.sha256(target.read_bytes()).hexdigest() == meta["sha256"]:
                identical.append(rel)
            else:
                different.append(rel)
        return identical, missing, different

    # ---------- restore ----------
    def restore(self, force: bool = False):
        """Put vaulted files back. Returns (restored, skipped) lists of relative paths."""
        restored, skipped = [], []
        for rel, meta in sorted(self.index.items()):
            src, target = self.dir / rel, self.root / rel
            if not src.is_file():
                skipped.append(rel)
                continue
            if target.is_file():
                cur = file_entropy(target, config.ENTROPY_SAMPLE_BYTES)
                if hashlib.sha256(target.read_bytes()).hexdigest() == meta["sha256"]:
                    continue                                   # already intact
                turned_random = (cur and cur[1] >= config.ENTROPY_MIN_BYTES
                                 and meta["entropy"] is not None
                                 and cur[0] >= config.ENTROPY_HIGH
                                 and cur[0] - meta["entropy"] >= config.ENTROPY_JUMP)
                need = force or bool(turned_random)
            else:
                leftovers = glob.glob(glob.escape(str(target)) + ".*")   # e.g. name.locked
                need = force or bool(leftovers)
            if not need:
                skipped.append(rel)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            for leftover in glob.glob(glob.escape(str(target)) + ".*"):
                if leftover.endswith(".locked"):
                    Path(leftover).unlink(missing_ok=True)
            restored.append(rel)
        for p in self.root.rglob("*.locked"):          # encrypted decoys are not worth keeping
            if p.name[: -len(".locked")] in config.ALL_CANARY_NAMES:
                p.unlink(missing_ok=True)
        return restored, skipped


def main() -> None:
    ap = argparse.ArgumentParser(description="RansomTrap shadow vault")
    ap.add_argument("action", choices=["status", "restore", "verify"])
    ap.add_argument("--force", action="store_true", help="restore every vaulted file that differs")
    a = ap.parse_args()
    vault = Vault(config.WATCH_DIR, config.VAULT_DIR)
    if a.action == "status":
        print(f"Vault: {config.VAULT_DIR}\nProtected folder: {config.WATCH_DIR}\n"
              f"Files in vault: {len(vault.index)}")
    elif a.action == "verify":
        same, missing, different = vault.verify()
        print(f"Verified against the vault: {len(same)} identical, "
              f"{len(missing)} missing, {len(different)} different.")
        for rel in missing + different:
            print("  !", rel)
    else:
        restored, skipped = vault.restore(force=a.force)
        print(f"Restored {len(restored)} file(s) from the vault.")
        for rel in restored[:15]:
            print("  +", rel)
        if len(restored) > 15:
            print(f"  ... and {len(restored) - 15} more")


if __name__ == "__main__":
    main()
