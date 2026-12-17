"""RansomTrap alerts by email and/or Telegram (standard library only).

Secrets live in a .env file that Git ignores. Set up any channel (or several):
    python ntfy_setup.py         (push to your phone over plain HTTPS)
    python email_setup.py
    python telegram_setup.py
Check with   python alerts.py status   and   python alerts.py test

Alerts never slow down detection: messages go into a queue and a background
thread sends them, retrying a few times. Identical messages inside
ALERT_DEDUP_SECONDS are dropped, and each channel is rate limited.
"""
import json
import os
import queue
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlparse

import config

ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


# ---------------------------------------------------------------- .env handling
def load_env(path: Path = None) -> dict:
    values = {}
    try:
        for line in (path or ENV_FILE).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def update_env(values: dict) -> None:
    """Write the given KEY=VALUE pairs into .env, keeping every other line."""
    keep = []
    if ENV_FILE.exists():
        keep = [line for line in ENV_FILE.read_text(encoding="utf-8").splitlines()
                if line.split("=", 1)[0].strip() not in values]
    keep += [f"{key}={value}" for key, value in values.items()]
    ENV_FILE.write_text("\n".join(keep) + "\n", encoding="utf-8")


def git_ignores_env() -> None:
    """Warn if Git would upload .env (it holds your secrets)."""
    try:
        result = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT,
                                stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    except FileNotFoundError:
        return
    if result.returncode == 0:
        print("Good: Git ignores .env, so your secrets will not be uploaded to GitHub.")
    elif result.returncode == 1:
        print("WARNING: Git is NOT ignoring .env. Add a line  .env  to .gitignore before you commit!")


def _setting(name: str):
    return os.environ.get(name) or load_env().get(name)


def get_settings():
    """Telegram token and chat ID."""
    return _setting("TELEGRAM_BOT_TOKEN"), _setting("TELEGRAM_CHAT_ID")


def get_email_settings():
    keys = ("EMAIL_SMTP_HOST", "EMAIL_SMTP_PORT", "EMAIL_SECURITY",
            "EMAIL_USER", "EMAIL_PASSWORD", "EMAIL_TO")
    s = {key: _setting(key) for key in keys}
    if not (s["EMAIL_SMTP_HOST"] and s["EMAIL_USER"] and s["EMAIL_PASSWORD"] and s["EMAIL_TO"]):
        return None
    s["EMAIL_SMTP_PORT"] = int(s["EMAIL_SMTP_PORT"] or 587)
    s["EMAIL_SECURITY"] = (s["EMAIL_SECURITY"] or "starttls").lower()
    return s


def get_ntfy_settings():
    topic = _setting("NTFY_TOPIC")
    if not topic:
        return None
    return {"topic": topic, "server": (_setting("NTFY_SERVER") or "https://ntfy.sh").rstrip("/")}


# ---------------------------------------------------------------- Telegram
def api_base() -> str:
    # Only changed by the automated tests, which talk to a fake Telegram on this machine.
    return os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")


def telegram_call(token: str, method: str, payload: dict = None, timeout: float = 15) -> dict:
    """Call one Telegram Bot API method.
    Returns {"ok", "result", "error", "code", "retry_after"}. Never raises, never leaks the token."""
    url = f"{api_base()}/bot{token}/{method}"
    request = urllib.request.Request(
        url, data=json.dumps(payload or {}).encode("utf-8"),
        headers={"Content-Type": "application/json"})
    code = 200
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        code = err.code
        try:
            body = json.loads(err.read().decode("utf-8"))
        except (OSError, ValueError):
            body = {"ok": False, "description": f"HTTP {err.code}"}
    except (urllib.error.URLError, OSError, ValueError) as err:
        text = str(err).replace(token, "<token>")
        return {"ok": False, "result": None, "error": f"network problem: {text}", "code": None,
                "retry_after": None}
    if body.get("ok"):
        return {"ok": True, "result": body.get("result"), "error": None, "code": code,
                "retry_after": None}
    return {"ok": False, "result": None,
            "error": str(body.get("description", "unknown error")).replace(token, "<token>"),
            "code": body.get("error_code", code),
            "retry_after": (body.get("parameters") or {}).get("retry_after")}


class TelegramSender:
    name = "Telegram"
    gap = 1.1                                  # Telegram allows about one message per second per chat
    PERMANENT = (400, 401, 403, 404)           # retrying cannot fix a wrong token or chat ID

    def __init__(self, token: str, chat_id: str):
        self.token, self.chat_id = token, chat_id

    def send(self, text: str) -> dict:
        reply = telegram_call(self.token, "sendMessage", {
            "chat_id": self.chat_id, "text": text[:4000], "disable_web_page_preview": True})
        return {"ok": reply["ok"], "error": reply["error"], "retry_after": reply["retry_after"],
                "permanent": reply["code"] in self.PERMANENT}


# ---------------------------------------------------------------- email
def send_email(settings: dict, subject: str, body: str, urgent: bool = False) -> dict:
    """Send one email. Returns {"ok", "error", "permanent", "retry_after"}. Never raises."""
    host, port, security = settings["EMAIL_SMTP_HOST"], settings["EMAIL_SMTP_PORT"], settings["EMAIL_SECURITY"]
    user, password = settings["EMAIL_USER"], settings["EMAIL_PASSWORD"]
    if security == "none" and host not in LOCAL_HOSTS:
        return {"ok": False, "permanent": True, "retry_after": None,
                "error": "refusing to send a password without encryption (use starttls or ssl)"}
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = subject, user, settings["EMAIL_TO"]
    if urgent:
        message["X-Priority"], message["Importance"] = "1", "high"
    message.set_content(body)
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=20, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(host, port, timeout=20)
        with server:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
            server.login(user, password)
            server.send_message(message)
        return {"ok": True, "error": None, "permanent": False, "retry_after": None}
    except smtplib.SMTPServerDisconnected:
        return {"ok": False, "permanent": False, "retry_after": None,
                "error": "the connection was closed before the mail server answered. A network "
                         "firewall, a VPN or antivirus 'mail scanning' is probably interfering "
                         "(run  python net_check.py  to see which channels your network allows)"}
    except smtplib.SMTPAuthenticationError:
        return {"ok": False, "permanent": True, "retry_after": None,
                "error": "the mail server rejected the login (wrong address or app password?)"}
    except (smtplib.SMTPException, OSError) as err:
        return {"ok": False, "permanent": False, "retry_after": None,
                "error": f"mail problem: {str(err).replace(password, '<password>')}"}


class EmailSender:
    name = "email"
    gap = 0.5

    def __init__(self, settings: dict):
        self.settings = settings

    def send(self, text: str) -> dict:
        title = text.splitlines()[0] if text else "alert"
        urgent = any(word in text for word in ("PROBABLE RANSOMWARE", "FROZEN", "KILLED"))
        return send_email(self.settings, f"RansomTrap: {title}", text, urgent)


class NtfySender:
    """Push notifications through ntfy (https://ntfy.sh): plain HTTPS, no account needed.
    Anyone who knows the topic name can read it, so the topic is a long random string."""
    name = "ntfy"
    gap = 0.5
    PERMANENT = (400, 401, 403, 404)
    # (text to look for, priority, emoji tag), first match wins
    RULES = [("PROBABLE RANSOMWARE", "urgent", "rotating_light"), ("FROZEN", "urgent", "octagonal_sign"),
             ("KILLED", "high", "skull"), ("NO ACTION", "high", "warning"), ("Suspicious", "high", "warning"),
             ("Suspect found", "high", "mag"), ("resumed", "default", "arrow_forward"),
             ("started", "low", "white_check_mark"), ("stopped", "low", "stop_button")]

    def __init__(self, topic: str, server: str = "https://ntfy.sh"):
        self.topic, self.server = topic, server.rstrip("/")

    def send(self, text: str) -> dict:
        if not self.server.startswith("https://") and urlparse(self.server).hostname not in LOCAL_HOSTS:
            return {"ok": False, "permanent": True, "retry_after": None,
                    "error": "refusing to send alerts over unencrypted HTTP"}
        first = (text.splitlines() or ["alert"])[0]
        title = "RansomTrap: " + first.encode("ascii", "ignore").decode().strip()   # headers must be ASCII
        priority, tag = "default", ""
        for needle, pri, emoji in self.RULES:
            if needle in text:
                priority, tag = pri, emoji
                break
        headers = {"Title": title, "Priority": priority}
        if tag:
            headers["Tags"] = tag
        request = urllib.request.Request(f"{self.server}/{self.topic}", data=text.encode("utf-8"),
                                         headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=15):
                pass
            return {"ok": True, "error": None, "permanent": False, "retry_after": None}
        except urllib.error.HTTPError as err:
            retry = err.headers.get("Retry-After")
            return {"ok": False, "error": f"ntfy answered HTTP {err.code}",
                    "permanent": err.code in self.PERMANENT,
                    "retry_after": float(retry) if retry and retry.isdigit() else None}
        except (urllib.error.URLError, OSError) as err:
            return {"ok": False, "permanent": False, "retry_after": None,
                    "error": f"network problem: {err}"}


# ---------------------------------------------------------------- alert delivery
class NullAlerter:
    """Used when alerts are off or not configured."""
    channel_names = []
    def notify(self, text): pass
    def on_level(self, level, score, breakdown): pass
    def startup(self, mode, path, decoys, threshold): pass
    def shutdown(self): pass
    def close(self, timeout=None): pass


class QueuedAlerter:
    """Queues messages and sends them on a background thread through one channel."""

    def __init__(self, sender):
        self.sender = sender
        self.channel_names = [sender.name]
        self.host = socket.gethostname()
        self.sent = 0
        self.dropped = 0
        self._queue = queue.Queue(maxsize=50)
        self._recent = {}                  # message text -> when it was last queued
        threading.Thread(target=self._worker, daemon=True).start()

    # ---------- what the rest of RansomTrap calls ----------
    def notify(self, text: str) -> None:
        text = f"{text}\nHost: {self.host}"
        now = time.monotonic()
        if now - self._recent.get(text, -1e9) < config.ALERT_DEDUP_SECONDS:
            return
        self._recent[text] = now
        if len(self._recent) > 200:
            self._recent = {t: w for t, w in self._recent.items()
                            if now - w < config.ALERT_DEDUP_SECONDS}
        try:
            self._queue.put_nowait(text)
        except queue.Full:
            self.dropped += 1

    def on_level(self, level: str, score: int, breakdown: str) -> None:
        if level == "critical":
            self.notify(f"\U0001F6A8 PROBABLE RANSOMWARE\nThreat score {score}/"
                        f"{config.SCORE_RESPONSE_THRESHOLD} ({breakdown})\n"
                        f"Looking for the responsible process...")
        elif level == "suspicious":
            self.notify(f"\u26A0\uFE0F Suspicious activity\nThreat score {score}/"
                        f"{config.SCORE_RESPONSE_THRESHOLD} ({breakdown})\nNo action taken yet.")
        elif level == "watch" and config.ALERT_ON_WATCH:
            self.notify(f"\U0001F440 Watch level\nThreat score {score}/"
                        f"{config.SCORE_RESPONSE_THRESHOLD} ({breakdown})")

    def startup(self, mode, path, decoys, threshold) -> None:
        if config.ALERT_ON_START_STOP:
            self.notify(f"\u2705 RansomTrap started\nWatching: {path}\nMode: {mode} | "
                        f"decoys per folder: {decoys} | response threshold: {threshold}")

    def shutdown(self) -> None:
        if config.ALERT_ON_START_STOP:
            self.notify("\u23F9 RansomTrap stopped")

    def close(self, timeout: float = None) -> None:
        """Let queued messages go out before the program exits (never longer than 30 s)."""
        if timeout is None:
            timeout = min(30, 5 + self._queue.unfinished_tasks * (self.sender.gap + 2))
        end = time.time() + timeout
        while self._queue.unfinished_tasks and time.time() < end:
            time.sleep(0.05)
        if self.dropped:
            print(f"[alerts] {self.dropped} alert(s) were dropped because too many arrived at once.")

    # ---------- background sender ----------
    def _worker(self) -> None:
        while True:
            try:
                text = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._send(text)
            finally:
                self._queue.task_done()
            time.sleep(self.sender.gap)

    def _send(self, text: str) -> bool:
        reply = {}
        for attempt in range(3):
            reply = self.sender.send(text)
            if reply["ok"]:
                self.sent += 1
                return True
            if reply.get("permanent") or attempt == 2:
                break
            time.sleep(min(reply.get("retry_after") or 2 ** attempt, 30))
        print(f"[alerts] could not send an alert by {self.sender.name}: {reply.get('error')}", flush=True)
        return False


def TelegramAlerter(token: str, chat_id: str) -> QueuedAlerter:
    return QueuedAlerter(TelegramSender(token, chat_id))


class MultiAlerter:
    """Sends every alert through every configured channel."""

    def __init__(self, channels):
        self.channels = channels
        self.channel_names = [name for c in channels for name in c.channel_names]

    def notify(self, text): [c.notify(text) for c in self.channels]
    def on_level(self, level, score, breakdown): [c.on_level(level, score, breakdown) for c in self.channels]
    def startup(self, mode, path, decoys, threshold): [c.startup(mode, path, decoys, threshold) for c in self.channels]
    def shutdown(self): [c.shutdown() for c in self.channels]
    def close(self, timeout=None): [c.close(timeout) for c in self.channels]


def make_alerter(disabled: bool = False):
    if disabled or not config.ALERTS_ENABLED:
        return NullAlerter()
    channels, names = [], []
    token, chat = get_settings()
    if token and chat:
        channels.append(QueuedAlerter(TelegramSender(token, chat)))
        names.append("Telegram")
    email = get_email_settings()
    if email:
        channels.append(QueuedAlerter(EmailSender(email)))
        names.append(f"email to {email['EMAIL_TO']}")
    ntfy = get_ntfy_settings()
    if ntfy:
        channels.append(QueuedAlerter(NtfySender(ntfy["topic"], ntfy["server"])))
        names.append("ntfy push")
    if not channels:
        print("Alerts: not set up (run  python ntfy_setup.py  or  python email_setup.py  to enable them).")
        return NullAlerter()
    print("Alerts enabled: " + ", ".join(names))
    return channels[0] if len(channels) == 1 else MultiAlerter(channels)


# ---------------------------------------------------------------- command line
def main() -> None:
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    token, chat = get_settings()
    email = get_email_settings()
    if action == "status":
        print(f".env file: {'found' if ENV_FILE.exists() else 'not found'} ({ENV_FILE})")
        print("Email:    ", f"set (from {email['EMAIL_USER']} to {email['EMAIL_TO']} via "
                            f"{email['EMAIL_SMTP_HOST']}:{email['EMAIL_SMTP_PORT']})" if email else "NOT set")
        print("Telegram: ", f"set (token ends with ...{token[-4:]}, chat {chat})" if token and chat else "NOT set")
        ntfy = get_ntfy_settings()
        print("ntfy:     ", f"set (topic {ntfy['topic']} on {ntfy['server']})" if ntfy else "NOT set")
    elif action == "test":
        ntfy = get_ntfy_settings()
        if not email and not (token and chat) and not ntfy:
            sys.exit("Nothing is set up yet. Run:  python ntfy_setup.py  (or email_setup.py)")
        host = socket.gethostname()
        if email:
            r = send_email(email, "RansomTrap: test message", f"RansomTrap test message. Email alerts work.\nHost: {host}")
            print("Email: test message sent. Check your inbox (and the spam folder)." if r["ok"]
                  else f"Email: could not send: {r['error']}")
        if ntfy:
            r = NtfySender(ntfy["topic"], ntfy["server"]).send(f"RansomTrap test message. Push alerts work.\nHost: {host}")
            print("ntfy: test message sent. Check your phone." if r["ok"] else f"ntfy: could not send: {r['error']}")
        if token and chat:
            r = telegram_call(token, "sendMessage", {"chat_id": chat, "text": f"RansomTrap test message.\nHost: {host}"})
            print("Telegram: test message sent." if r["ok"] else f"Telegram: could not send: {r['error']}")
    else:
        sys.exit("Usage: python alerts.py status | test")


if __name__ == "__main__":
    main()
