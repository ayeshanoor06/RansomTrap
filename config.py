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
# Every name MUST start with "!_" (it sorts first, and the benchmark relies on it).
ALL_CANARY_NAMES = [
    "!_passwords_backup.docx", "!_tax_records_2025.xlsx", "!_bank_login_details.docx",
    "!_client_contacts.xlsx", "!_wallet_recovery_phrase.txt", "!_scanned_passport.pdf",
]
CANARY_COUNT = 6                                  # decoys per folder (1 to 6). Measured: 6 loses ~65% fewer files than 2.
CANARY_NAMES = ALL_CANARY_NAMES[:CANARY_COUNT]
CANARY_HIDDEN = True          # hide them from normal users (Windows hidden attribute)
CANARY_QUIET_SECONDS = 2.0    # ignore events caused by our own writes
CANARY_POLL_SECONDS = 0.05     # fast path: re-check every canary this often, independent of file events

# ---------------- Phase 5: process attribution and response ----------------
RESPONSE_MODE = "alert"                  # alert | suspend | kill  (override: python monitor.py --mode suspend)
RESPONSE_WINDOW_SECONDS = 2.0            # "recent writes" window used to rank processes
RESPONSE_MIN_WRITE_BYTES = 8_000         # ignore processes that wrote less than this recently
RESPONSE_IDENTIFY_TIMEOUT = 4.0          # how long to keep looking for a suspect
RESPONSE_COOLDOWN_SECONDS = 15.0         # minimum gap between automatic responses
TRACKER_INTERVAL_SECONDS = 1.0           # pause between background sweeps (a sweep itself takes 0.3-0.6 s on Windows)
TRACKER_HISTORY_SECONDS = 30.0           # history kept to learn each process's normal rate

# Never suspended or killed, whatever they write.
PROTECTED_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe",
    "fontdrvhost.exe", "msmpeng.exe", "securityhealthservice.exe", "searchindexer.exe",
}

# Confidence gate: a suspect must have written roughly as many bytes as appeared
# in the protected folder during the same window (ratio = process / folder).
# A loud but unrelated process (browser, updater) falls outside this band and is left alone.
RESPONSE_MATCH_MIN_RATIO = 0.6
RESPONSE_MATCH_MAX_RATIO = 2.0

# Safety net so the demo never freezes the tools you run it from. NOTE: this is by
# NAME only, so real malware could masquerade as one of these. A production tool
# would verify the executable's path and digital signature instead.
DEMO_SAFE_PROCESSES = {
    "code.exe", "pet.exe", "chrome.exe", "msedge.exe", "firefox.exe",
    "windowsterminal.exe", "openconsole.exe", "conhost.exe",
}

# Browsers and editors are multi-process. A suspect with more related processes
# than this is refused (alert only), because freezing a big tree is rarely right.
RESPONSE_MAX_TREE_PROCESSES = 3

TRACKER_YOUNG_SECONDS = 10.0            # processes younger than this count all their writes as recent

# ---------------- Phase 6: threat scoring ----------------
# Each signal adds points. Points from the last SCORE_WINDOW_SECONDS are summed,
# with a cap per signal type so one noisy signal can never reach the threshold alone.
SCORE_WINDOW_SECONDS = 30.0
SCORE_WEIGHTS = {"CANARY": 50, "BURST": 30, "ENTROPY_JUMP": 10, "HIGH_ENTROPY_NEW": 4}
SCORE_CAPS    = {"CANARY": 150, "BURST": 30, "ENTROPY_JUMP": 70, "HIGH_ENTROPY_NEW": 40}
SCORE_LEVEL_WATCH = 30           # printed as WATCH
SCORE_LEVEL_SUSPICIOUS = 60      # printed as SUSPICIOUS
SCORE_RESPONSE_THRESHOLD = 100   # CRITICAL: starts the response engine

TRACKER_HOT_YOUNG_SECONDS = 60.0        # quick refresh covers processes younger than this, plus any that were writing
TRACKER_HOT_MAX = 30                    # the quick refresh never reads more processes than this

# ---------------- Phase 7: shadow vault ----------------
VAULT_ENABLED = True
VAULT_DIR = Path(r"C:\RansomTrapVault")   # must be OUTSIDE the protected folder
VAULT_HOLD_SECONDS = 30.0                 # a change must stay unflagged this long before it is copied in
VAULT_FREEZE_SECONDS = 120.0              # after any threat level above normal, stop updating the vault

# ---------------- Phase 8: phone alerts (Telegram) ----------------
# The token and chat ID live in .env (never in this file). Set up with: python telegram_setup.py
ALERTS_ENABLED = True
ALERT_ON_WATCH = False            # WATCH is low-level noise; SUSPICIOUS and CRITICAL always alert
ALERT_ON_START_STOP = True        # "RansomTrap started / stopped" messages
ALERT_DEDUP_SECONDS = 30.0        # an identical message is not sent twice within this time

# ---------------- Phase 9: live dashboard ----------------
DASHBOARD_ENABLED = True
DASHBOARD_PORT = 8765             # listens on 127.0.0.1 only; tries the next 9 ports if busy

IGNORED_FILES = ("SANDBOX_OK.txt",)       # test-harness files that are not user data (never vaulted)
