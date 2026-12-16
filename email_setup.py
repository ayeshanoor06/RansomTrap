"""One-time email alert setup.   Run:  python email_setup.py

You need an "app password": a separate, limited password for this one tool.
Never type your normal email password here.
  Gmail: turn on 2-Step Verification, then create an app password at
         https://myaccount.google.com/apppasswords
This script asks for your address and the app password (typed hidden), tests the
connection, sends you a test email, and saves the settings to .env (ignored by Git).
"""
import getpass
import sys

from alerts import ENV_FILE, send_email, update_env
from telegram_setup import git_ignores_env

# provider -> (smtp host, connection types to try in order)
PROVIDERS = {
    "gmail.com": ("smtp.gmail.com", [("starttls", 587), ("ssl", 465)]),
    "googlemail.com": ("smtp.gmail.com", [("starttls", 587), ("ssl", 465)]),
    "outlook.com": ("smtp-mail.outlook.com", [("starttls", 587)]),
    "hotmail.com": ("smtp-mail.outlook.com", [("starttls", 587)]),
    "live.com": ("smtp-mail.outlook.com", [("starttls", 587)]),
    "yahoo.com": ("smtp.mail.yahoo.com", [("starttls", 587), ("ssl", 465)]),
}


def main() -> None:
    print("RansomTrap email alert setup\n")
    address = input("Your email address (alerts are sent FROM and TO this by default): ").strip()
    if "@" not in address:
        sys.exit("That does not look like an email address.")
    domain = address.split("@", 1)[1].lower()

    if domain in PROVIDERS:
        host, attempts = PROVIDERS[domain]
    else:
        host = input("Your provider's SMTP server (for example smtp.example.com): ").strip()
        port = int(input("Port [587]: ").strip() or 587)
        security = input("Security: starttls, ssl or none [starttls]: ").strip().lower() or "starttls"
        attempts = [(security, port)]

    password = getpass.getpass("Paste the APP PASSWORD (hidden), then press Enter: ").replace(" ", "").strip()
    if not password:
        sys.exit("No password entered.")
    to = input(f"Send alerts to [{address}]: ").strip() or address

    last = None
    for security, port in attempts:
        print(f"Trying {host} port {port} ({security}) ...")
        settings = {"EMAIL_SMTP_HOST": host, "EMAIL_SMTP_PORT": port, "EMAIL_SECURITY": security,
                    "EMAIL_USER": address, "EMAIL_PASSWORD": password, "EMAIL_TO": to}
        last = send_email(settings, "RansomTrap: email alerts connected",
                          "This is the RansomTrap test email. If you can read it, alerts will reach you here.")
        if last["ok"]:
            break
        print(f"  failed: {last['error']}")
        if last["permanent"]:
            break
    if not last or not last["ok"]:
        sys.exit("\nNothing was saved. If the message says the login was rejected, check that 2-Step "
                 "Verification is on and that you pasted an APP PASSWORD, not your normal one.\n"
                 "If it says mail problem or timed out, this network may block mail ports; try another network.")

    update_env({key: str(value) for key, value in settings.items()})
    print(f"\nTest email sent to {to}. Check your inbox (and the spam folder).")
    print(f"Settings saved to {ENV_FILE}")
    git_ignores_env()
    print("\nKeep .env private. If the app password ever leaks, delete it in your account's "
          "security page and create a new one.")


if __name__ == "__main__":
    main()
