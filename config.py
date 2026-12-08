"""Central settings for RansomTrap. Tune thresholds here."""
from pathlib import Path

# Sandbox folder. Never point this at your real documents while testing.
WATCH_DIR = Path(r"C:\RansomTrapTest")

# Burst detection: too many different files touched in a short window.
BURST_WINDOW_SECONDS = 5.0
BURST_THRESHOLD = 20
BURST_COOLDOWN_SECONDS = 10.0

# Entropy detection (values are bits per byte, max 8.0).
ENTROPY_SAMPLE_BYTES = 4096   # only the start of each file is read
ENTROPY_MIN_BYTES = 512       # smaller files give unreliable entropy
ENTROPY_HIGH = 7.5            # "looks encrypted or compressed"
ENTROPY_JUMP = 2.0            # minimum rise versus the file's previous entropy

# Canary (decoy) files. Sort-first names so ransomware that walks folders
# alphabetically hits them early.
CANARY_NAMES = ["!_passwords_backup.docx", "!_tax_records_2025.xlsx"]
CANARY_HIDDEN = True          # hide them from normal users (Windows hidden attribute)
CANARY_QUIET_SECONDS = 2.0    # ignore events caused by our own writes

# ---------------- Phase 5: process attribution and response ----------------
RESPONSE_MODE = "alert"                  # alert | suspend | kill  (override: python monitor.py --mode suspend)
RESPONSE_TRIGGERS = {"CANARY", "BURST"}  # temporary rule; Phase 6 replaces it with a score
RESPONSE_WINDOW_SECONDS = 2.0            # "recent writes" window used to rank processes
RESPONSE_MIN_WRITE_BYTES = 8_000         # ignore processes that wrote less than this recently
RESPONSE_IDENTIFY_TIMEOUT = 3.0          # how long to keep looking for a suspect
RESPONSE_COOLDOWN_SECONDS = 15.0         # minimum gap between automatic responses
TRACKER_INTERVAL_SECONDS = 0.25          # how often process write counters are sampled
TRACKER_HISTORY_SECONDS = 30.0           # history kept to learn each process's normal rate

# Never suspended or killed, whatever they write.
PROTECTED_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe",
    "fontdrvhost.exe", "msmpeng.exe", "securityhealthservice.exe", "searchindexer.exe",
}
