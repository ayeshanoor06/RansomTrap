RansomTrap

A Windows ransomware early-warning and containment prototype written in Python. It watches a protected folder, spots ransomware-like behaviour, freezes the responsible process, and restores any files that were encrypted before it stopped.

Status: in development. Test only inside a sandbox folder. The simulator in this repo is a reversible test tool, not real malware.

How it works
Layer	What it does
Decoy files (canaries)	Hidden bait files in every folder. Any change or removal is a strong signal. They are also polled directly every 50 ms, because Windows delivers file-change events about a second late.
Behaviour signals	Bursts of file changes, files whose entropy suddenly jumps, new high-entropy files.
Threat scoring	Signals carry capped points. Only a combined score of 100 starts a response, so no single noisy signal can.
Attribution	Finds the process whose written bytes match the bytes that changed in the folder. Protected, system and multi-process (browser-like) processes are never touched. If nothing matches well, it takes no action.
Response	Suspend first (reversible), then kill on confirmation.
Shadow vault	Clean copies kept outside the folder; changes are held 30 s before being copied in, and the vault freezes while a threat is active, so it is never fed encrypted data. python vault.py restore and verify.
Results (measured on a Windows laptop)

Simulated attack: 37 files encrypted in random order, one file every 0.1 s, "write a new .locked file then delete the original" style. Threshold 100, 8 runs per setting, alternating.

Decoys per folder	Real files lost (mean)	Range	Std dev (n-1)	Restored and verified
2	13.1 (35% of 37)	5 to 22	5.1	8 of 8
6	4.6 (12% of 37)	1 to 9	2.6	8 of 8
6 decoys lost fewer files in all 8 paired rounds (difference about 8.5 files, about 4 standard errors; sign test p = 0.008).
Every one of the 16 runs was restored byte-for-byte from the vault (python vault.py verify).
Once the incident starts, the right process is normally frozen in 30 to 80 ms (worst case 0.46 s).
A single harmless decoy touch raises a warning but never freezes or kills anything.

Reproduce: python benchmark.py --runs 8 --thresholds 100 --canary-counts 2,6

In alphabetical order the decoys sort first, and a test attack lost 0 real files. Random order is the more realistic and harder case.

Live dashboard

python monitor.py --mode suspend --open-dashboard opens http://127.0.0.1:8765 in your browser. It shows the threat meter, an incident timeline (files encrypted over time, which goes flat at the moment the process is frozen), the flagged process and its evidence, decoys touched, what RansomTrap did, and raw file activity. It is read-only, listens on 127.0.0.1 only, and rejects requests with a foreign Host header. File times on the timeline come from the files' own modification times, so Windows' delayed change notifications do not distort the curve.

Alerts (push, email and/or Telegram)

Pick whatever works on your network; python net_check.py tells you which channels are reachable.

Push to your phone over plain HTTPS: python ntfy_setup.py (free ntfy app, no account).
Email: python email_setup.py (Gmail needs an app password).
Telegram: python telegram_setup.py.

Secrets are typed hidden and saved only to .env, which Git ignores. Check with python alerts.py test. You get a message when the monitor starts and stops, at SUSPICIOUS and CRITICAL threat levels, and when a process is frozen, killed, resumed, or when nothing matched. Alerts never block detection and are never sent during benchmark.py.

Roadmap
[x] Phase 1: folder watcher
[x] Phase 2: entropy and burst detection
[x] Phase 3: canary files
[x] Phase 4: safe ransomware simulator
[x] Phase 5: process attribution and suspend/kill
[x] Phase 6: threat scoring engine
[x] Phase 7: shadow vault and restore
[x] Phase 8: phone alerts (email, Telegram)
[x] Phase 9: live dashboard
Setup (Windows)
powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python simulator/fake_ransomware.py setup
python monitor.py --mode suspend

In a second window: python simulator/fake_ransomware.py attack --order random. When a process is suspended, type k then y to kill it. Afterwards: python vault.py restore.

Limitations
User-mode Python prototype. Kernel-level or very fast ransomware can outrun it, and some files are always encrypted before detection. That is what the vault is for.
Attribution is a heuristic (matching written volume), not proof. Several incidents were decided only because a noisier process was on the protected list. Exact attribution needs Sysmon or ETW.
Ransomware that skips hidden files would ignore the decoys.
The vault is on the same disk and user account; ransomware that knew about it could encrypt it too. A real product would keep it off-device or write-protected.
Results come from a simulator with a fixed speed and file layout, on one machine.
Not a replacement for antivirus.