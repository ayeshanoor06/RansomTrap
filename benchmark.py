"""RansomTrap benchmark: repeat the attack automatically and print a results table.

    python benchmark.py                                  5 rounds at thresholds 100 and 50, interleaved
    python benchmark.py --runs 3 --thresholds 100        3 runs at one threshold
    python benchmark.py --runs 8 --thresholds 100 --canary-counts 2,6   compare decoy density
    python benchmark.py --order alphabetical --style inplace

One run = reset the sandbox -> start the monitor (suspend mode) -> attack ->
   * if the monitor suspends the simulator (and only the simulator), kill it;
   * if it suspends anything else, resume it and mark the run WRONG PROCESS;
-> count the real files lost -> restore from the vault and verify -> stop the monitor.
After the attack runs, one "benign canary touch" check per threshold confirms that a
single harmless canary change does NOT make the monitor act.
Everything stays inside the sandbox folder. About 15 seconds per run.
"""
import argparse
import re
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

import config
from vault import Vault

ROOT = Path(__file__).resolve().parent
SIM = "simulator/fake_ransomware.py"
STAMP = re.compile(r"^\[(\d\d):(\d\d):(\d\d)\.(\d{3})\]")


def stamp_of(line):
    m = STAMP.match(line)
    if not m:
        return None
    h, mi, s, ms = (int(x) for x in m.groups())
    return h * 3600 + mi * 60 + s + ms / 1000


class Proc:
    """A child python process whose output is collected on a background thread."""

    def __init__(self, args):
        self.p = subprocess.Popen(
            [sys.executable, "-u", *args], cwd=ROOT, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", errors="replace", bufsize=1)
        self.lines = []                                   # (monitor clock or None, text)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for raw in self.p.stdout:
            line = raw.rstrip("\n")
            self.lines.append((stamp_of(line), line))

    def send(self, text):
        try:
            self.p.stdin.write(text)
            self.p.stdin.flush()
        except (OSError, ValueError):
            pass

    def wait_for(self, pattern, timeout, start=0):
        rx = re.compile(pattern)
        end = time.time() + timeout
        while True:
            for i in range(start, len(self.lines)):
                st, ln = self.lines[i]
                m = rx.search(ln)
                if m:
                    return i, st, ln, m
            if time.time() >= end:
                return None
            time.sleep(0.02)

    def first(self, pattern, start=0):
        rx = re.compile(pattern)
        for st, ln in self.lines[start:]:
            if rx.search(ln):
                return st, ln
        return None, None

    def stop(self):
        self.send("q\n")
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


def sim(*args):
    subprocess.run([sys.executable, SIM, *args], cwd=ROOT, check=True, capture_output=True)


def start_monitor(threshold, canaries):
    sim("reset")
    sim("setup")
    mon = Proc(["monitor.py", "--mode", "suspend", "--threshold", str(threshold),
                "--canaries", str(canaries), "--no-alerts", "--no-dashboard"])
    if not mon.wait_for(r"^Commands:", 60):
        print("  monitor did not start. Its output:")
        for _, ln in mon.lines[-15:]:
            print("   ", ln)
        mon.stop()
        return None
    # canary changes in the first CANARY_QUIET_SECONDS are ignored as the monitor's own writes,
    # and the first process sweep needs a moment too
    time.sleep(config.CANARY_QUIET_SECONDS + 0.5)
    return mon


def real_locked():
    return [p for p in Path(config.WATCH_DIR).rglob("*.locked") if not p.name.startswith("!_")]


def run_once(threshold, canaries, style, order, delay):
    mon = start_monitor(threshold, canaries)
    if mon is None:
        return {"threshold": threshold, "canaries": canaries, "result": "MONITOR DID NOT START"}
    start = len(mon.lines)
    att = Proc([SIM, "attack", "--style", style, "--delay", str(delay), "--order", order])
    hit = att.wait_for(r"\[simulator\] PID (\d+)", 30)
    attacker = int(hit[3].group(1)) if hit else None

    result, deadline = "NO RESPONSE (attack finished)", time.time() + 90
    while time.time() < deadline:
        hit = mon.wait_for(r"SUSPENDED: (.*)", 0.1, start)
        if hit:
            pids = {int(x) for x in re.findall(r"PID (\d+)", hit[3].group(1))}
            if attacker is not None and pids == {attacker}:
                mon.send("k\ny\n")
                result = "stopped"
            else:
                mon.send("r\n")
                result = "WRONG PROCESS: " + hit[3].group(1)
            break
        if att.p.poll() is not None:
            break
    try:
        att.p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        att.p.kill()
    time.sleep(1.0)                                       # last monitor lines may still be arriving

    t_canary, _ = mon.first(r"!! CANARY", start)
    t_crit, _ = mon.first(r"## THREAT\s+CRITICAL", start)
    t_inc, _ = mon.first(r">> RESPONSE\s+Incident", start)
    t_susp, _ = mon.first(r"SUSPENDED: ", start)
    _, suspect_line = mon.first(r"SUSPECT ", start)
    match = re.search(r"match ([\d.]+)", suspect_line or "")
    mon.stop()

    lost = len(real_locked())
    vault = Vault(config.WATCH_DIR, config.VAULT_DIR)
    restored, _ = vault.restore()
    same, missing, different = vault.verify()
    return {
        "threshold": threshold, "canaries": canaries, "result": result, "lost": lost, "restored": len(restored),
        "verified": not missing and not different,
        "canary_to_critical": (t_crit - t_canary) if t_crit and t_canary else None,
        "incident_to_frozen": (t_susp - t_inc) if t_susp and t_inc else None,
        "match": match.group(1) if match else None,
    }


def benign_touch(threshold, canaries):
    """One harmless canary modification must not cause any action."""
    mon = start_monitor(threshold, canaries)
    if mon is None:
        return "MONITOR DID NOT START"
    start = len(mon.lines)
    with open(Path(config.WATCH_DIR) / config.CANARY_NAMES[0], "ab") as fh:
        fh.write(b"\ntampered")
    time.sleep(config.RESPONSE_IDENTIFY_TIMEOUT + 2.5)
    suspended = mon.first(r"SUSPENDED: ", start)[1]
    incident = mon.first(r">> RESPONSE\s+Incident", start)[1] is not None
    if suspended:
        mon.send("r\n")
    mon.stop()
    sim("reset")
    if suspended:
        return "FAIL: it suspended something -> " + suspended.split("SUSPENDED: ")[1]
    return "pass: response started but took no action" if incident else "pass: only a WATCH alert"


def fmt(v, spec="{:.2f}s"):
    return spec.format(v) if v is not None else "-"


def main():
    ap = argparse.ArgumentParser(description="RansomTrap benchmark")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--thresholds", default="100,50")
    ap.add_argument("--canary-counts", default=str(config.CANARY_COUNT),
                    help="decoys per folder to compare, e.g. 2,6")
    ap.add_argument("--order", choices=["alphabetical", "random"], default="random")
    ap.add_argument("--style", choices=["replace", "inplace"], default="replace")
    ap.add_argument("--delay", type=float, default=0.1)
    ap.add_argument("--skip-benign", action="store_true")
    a = ap.parse_args()
    thresholds = [int(t) for t in a.thresholds.split(",")]
    counts = [int(c) for c in a.canary_counts.split(",")]
    combos = [(t, c) for t in thresholds for c in counts]

    rows = []
    for n in range(1, a.runs + 1):
        for t, c in combos:
            print(f"run {n}/{a.runs}, threshold {t}, {c} decoys/folder ...", flush=True)
            r = run_once(t, c, a.style, a.order, a.delay)
            r["run"] = n
            rows.append(r)
            print(f"   -> {r['result']}; real files lost: {r.get('lost', '-')}", flush=True)

    print(f"\nattack: style={a.style}, order={a.order}, delay={a.delay}s\n")
    print("| Threshold | Decoys | Run | Result | Real files lost | Restored | Verified | First canary -> CRITICAL | Incident -> frozen | Match |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['threshold']} | {r['canaries']} | {r['run']} | {r['result']} | {r.get('lost', '-')} | "
              f"{r.get('restored', '-')} | {'yes' if r.get('verified') else 'NO'} | "
              f"{fmt(r.get('canary_to_critical'))} | {fmt(r.get('incident_to_frozen'), '{:.3f}s')} | {r.get('match') or '-'} |")

    print("\nSummary (real files lost):")
    for t, c in combos:
        lost = [r["lost"] for r in rows if (r["threshold"], r["canaries"]) == (t, c) and "lost" in r]
        if lost:
            spread = statistics.pstdev(lost)
            print(f"  threshold {t}, {c} decoys/folder: mean {statistics.mean(lost):.1f}, "
                  f"min {min(lost)}, max {max(lost)}, spread (std dev) {spread:.1f}, over {len(lost)} runs")

    if not a.skip_benign:
        print("\nBenign canary touch (should cause no action):")
        for t, c in combos:
            print(f"  threshold {t}, {c} decoys/folder: {benign_touch(t, c)}")
    print("\nDone. The sandbox is restored.")


if __name__ == "__main__":
    main()
