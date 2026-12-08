"""Read-only Gmail OAuth authentication.

OAuth client credentials and token files are local user-owned files and are
intentionally not shipped in the project archive.
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CREDENTIALS_FILE = BASE_DIR / "credentials.json"
TOKEN_FILE = BASE_DIR / "token.json"
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]


def authenticate_gmail():
    # Lazy imports keep offline analysis and unit tests usable without the
    # Google API packages installed; Gmail scanning still requires them.
    try:
        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
        from googleapiclient.discovery import build
    except ImportError as exc:
        raise RuntimeError(
            "Gmail dependencies are missing. Install requirements.txt before scanning Gmail."
        ) from exc

    credentials = None
    if TOKEN_FILE.exists():
        credentials = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)

    if credentials and credentials.expired and credentials.refresh_token:
        try:
            credentials.refresh(Request())
        except Exception as exc:
            raise RuntimeError(
                "Saved Gmail authorization could not be refreshed. Remove the local "
                "gmail_security/token.json and authorize again."
            ) from exc

    if not credentials or not credentials.valid:
        if not CREDENTIALS_FILE.exists():
            raise FileNotFoundError(
                "Gmail OAuth client file is missing. Place your own credentials.json "
                "inside gmail_security/; it is not included in this archive."
            )
        flow = InstalledAppFlow.from_client_secrets_file(str(CREDENTIALS_FILE), SCOPES)
        credentials = flow.run_local_server(port=0, access_type="offline", prompt="consent")

    TOKEN_FILE.write_text(credentials.to_json(), encoding="utf-8")
    try:
        TOKEN_FILE.chmod(0o600)
    except OSError:
        pass

    return build("gmail", "v1", credentials=credentials, cache_discovery=False)


def test_gmail_connection() -> dict:
    service = authenticate_gmail()
    profile = service.users().getProfile(userId="me").execute()
    return {
        "email_address": profile.get("emailAddress", ""),
        "messages_total": profile.get("messagesTotal"),
        "threads_total": profile.get("threadsTotal"),
        "permission": "READ ONLY",
    }


if __name__ == "__main__":
    try:
        info = test_gmail_connection()
        print("Gmail connection successful (READ ONLY).")
        for key, value in info.items():
            print(f"{key.replace('_', ' ').title()}: {value}")
    except Exception as exc:
        print("Gmail authentication failed:", exc)
