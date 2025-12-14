# backend/store.py
from typing import Dict, Optional

# DEMO in-memory storage
users: Dict[str, dict] = {}

def get_user(username: str) -> Optional[dict]:
    return users.get(username)

def get_user_by_email(email: str) -> Optional[dict]:
    for u in users.values():
        if u.get("email") == email:
            return u
    return None

def create_user_local(username: str, password_hash: str, totp_secret: str):
    users[username] = {
        "username": username,
        "password": password_hash,
        "totp": totp_secret,
        "email": None,
        "sso_provider": None,
    }
    return users[username]

def create_or_update_user_sso(provider: str, email: str, username_hint: str):
    existing = get_user_by_email(email)
    if existing:
        existing["sso_provider"] = provider
        return existing

    username = username_hint
    i = 1
    while username in users:
        i += 1
        username = f"{username_hint}{i}"

    users[username] = {
        "username": username,
        "password": None,
        "totp": None,  # обычно 2FA для SSO делают отдельно, здесь оставим выключенным
        "email": email,
        "sso_provider": provider,
    }
    return users[username]