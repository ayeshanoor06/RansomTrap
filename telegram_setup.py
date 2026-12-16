"""One-time Telegram setup.   Run:  python telegram_setup.py

  1. you paste your bot token (typing is hidden; nothing is shown or logged)
  2. you press START in your bot and send it any message
  3. this script finds your chat ID, saves both values to .env, and sends a test message
"""
import getpass
import subprocess
import sys
import time

from alerts import ENV_FILE, ROOT, telegram_call


def save_env(token: str, chat_id) -> None:
    keep = []
    if ENV_FILE.exists():
        keep = [line for line in ENV_FILE.read_text(encoding="utf-8").splitlines()
                if not line.startswith(("TELEGRAM_BOT_TOKEN=", "TELEGRAM_CHAT_ID="))]
    keep += [f"TELEGRAM_BOT_TOKEN={token}", f"TELEGRAM_CHAT_ID={chat_id}"]
    ENV_FILE.write_text("\n".join(keep) + "\n", encoding="utf-8")


def git_ignores_env() -> None:
    try:
        result = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT,
                                stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    except FileNotFoundError:
        return
    if result.returncode == 0:
        print("Good: Git ignores .env, so your token will not be uploaded to GitHub.")
    elif result.returncode == 1:
        print("WARNING: Git is NOT ignoring .env. Add a line  .env  to .gitignore before you commit!")


def main() -> None:
    print("RansomTrap Telegram setup\n")
    token = getpass.getpass("Paste your bot token (hidden), then press Enter: ").strip()
    if not token:
        sys.exit("No token entered.")
    reply = telegram_call(token, "getMe")
    if not reply["ok"]:
        sys.exit(f"Telegram did not accept that token: {reply['error']}\n"
                 "Copy it again from @BotFather (the whole thing, including the colon).")
    bot = reply["result"].get("username", "your bot")
    print(f"Token accepted. Your bot is @{bot}.\n")
    print(f"Now, on your phone: open Telegram, search for @{bot}, press START,")
    print("and send it any message, for example: hi")
    print("Waiting up to 2 minutes for your message...")

    chat_id, name, offset = None, "", None
    deadline = time.time() + 120
    while chat_id is None and time.time() < deadline:
        payload = {"timeout": 10, "allowed_updates": ["message"]}
        if offset:
            payload["offset"] = offset
        reply = telegram_call(token, "getUpdates", payload, timeout=25)
        if not reply["ok"]:
            print(f"  (could not read messages: {reply['error']}; trying again)")
            time.sleep(3)
            continue
        for update in reply["result"]:
            offset = update["update_id"] + 1
            chat = (update.get("message") or {}).get("chat") or {}
            if chat.get("type") == "private":
                chat_id, name = chat["id"], chat.get("first_name", "")
                break
    if chat_id is None:
        sys.exit("No message arrived. Make sure you pressed START in the right bot, then run this again.")

    print(f"\nGot a message from {name or 'you'} (chat ID {chat_id}).")
    if input("Is that you? Only this chat will ever receive alerts. [y/N] ").strip().lower() != "y":
        sys.exit("Cancelled. Nothing was saved.")

    save_env(token, chat_id)
    print(f"Saved to {ENV_FILE}")
    git_ignores_env()
    sent = telegram_call(token, "sendMessage", {
        "chat_id": chat_id, "text": "\u2705 RansomTrap is connected. Alerts will arrive here."})
    print("Test message sent. Check your phone!" if sent["ok"] else f"Could not send the test: {sent['error']}")
    print("\nKeep .env private. Never paste the token anywhere. If it leaks, send /revoke to @BotFather.")


if __name__ == "__main__":
    main()
