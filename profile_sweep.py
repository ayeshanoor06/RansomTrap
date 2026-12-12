"""Where does a process sweep spend its time? Run this on Windows; takes ~5 seconds.

    python profile_sweep.py
"""
import time
from collections import defaultdict

import psutil


def timed(fn):
    start = time.perf_counter()
    try:
        fn()
        status = "ok"
    except psutil.AccessDenied:
        status = "denied"
    except (psutil.Error, OSError):
        status = "gone"
    return status, (time.perf_counter() - start) * 1000


def one_pass(label: str) -> None:
    t0 = time.perf_counter()
    procs = list(psutil.process_iter())
    iter_ms = (time.perf_counter() - t0) * 1000
    totals, counts, slowest = defaultdict(float), defaultdict(int), []
    for p in procs:
        for what, fn in (("create_time", p.create_time), ("io_counters", p.io_counters)):
            status, ms = timed(fn)
            totals[(what, status)] += ms
            counts[(what, status)] += 1
            if what == "io_counters":
                slowest.append((ms, p.pid, status))
    print(f"\n{label}: {len(procs)} processes, whole pass {iter_ms + sum(totals.values()):.0f} ms")
    print(f"  process_iter(): {iter_ms:.0f} ms")
    for (what, status), ms in sorted(totals.items()):
        n = counts[(what, status)]
        print(f"  {what:<12} {status:<7} {n:>4} calls  {ms:>7.0f} ms total  ({ms / n:.2f} ms each)")
    print("  slowest io_counters calls:")
    for ms, pid, status in sorted(slowest, reverse=True)[:5]:
        try:
            name = psutil.Process(pid).name()
        except psutil.Error:
            name = "?"
        print(f"    {ms:6.1f} ms  {name} (PID {pid}, {status})")


if __name__ == "__main__":
    one_pass("pass 1 (cold)")
    time.sleep(1)
    one_pass("pass 2 (warm)")
    time.sleep(1)
    one_pass("pass 3 (warm)")
