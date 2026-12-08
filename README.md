RansomTrap

A Windows ransomware early-warning prototype written in Python. It watches a protected folder, detects ransomware-like behaviour (mass file changes, sudden entropy jumps, canary file access) and, in later phases, contains the suspect process and alerts the user.

Status: in development. Test only inside a sandbox folder.

Roadmap
[x] Phase 1: folder watcher
[x] Phase 2: entropy and burst detection
[x] Phase 3: canary files
[x] Phase 4: safe ransomware simulator
[x] Phase 5: process attribution and suspend/kill
[ ] Phase 6: threat scoring engine
[ ] Phase 7: shadow vault and restore
[ ] Phase 8: Telegram alerts
[ ] Phase 9: live dashboard
Setup (Windows)
powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python monitor.py
Limitations

User-mode Python prototype. Fast kernel-level ransomware can outrun it, and some files may be changed before detection. Not a replacement for antivirus.