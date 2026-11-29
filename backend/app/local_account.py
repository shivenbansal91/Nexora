"""Create or reset a launcher-managed Nexora account."""

import hashlib
import json
import os
import secrets
import sys
from getpass import getpass
from pathlib import Path
from tempfile import NamedTemporaryFile

ACCOUNT_PATH = Path(__file__).resolve().parents[2] / 'data' / 'local' / 'account.json'


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if (len(email) > 254 or email.count('@') != 1 or not all(email.split('@'))
            or any(char.isspace() or not char.isprintable() for char in email)):
        raise ValueError('Enter a valid email address.')
    return email


def password_digest(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=3, maxmem=64 * 1024**2).hex()


def write_account(path: Path, email: str, password: str) -> None:
    salt = secrets.token_bytes(16)
    account = {'email': email, 'salt': salt.hex(), 'digest': password_digest(password, salt)}
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        json.dump(account, file)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def prompt_password() -> str:
    password = getpass('Password (at least 12 characters): ')
    if not 12 <= len(password) <= 128 or password != getpass('Confirm password: '):
        raise SystemExit('Use 12–128 characters and enter the same password twice.')
    return password


def main() -> None:
    print('Set up a launcher-managed Nexora account. Restart the server after a password reset.')
    try:
        email = normalize_email(input('Email: '))
    except ValueError as error:
        raise SystemExit(str(error)) from error
    write_account(ACCOUNT_PATH, email, prompt_password())
    print('Local account saved.')


def reset_user(email: str) -> None:
    from .db import SessionLocal
    from .models import AccountRow

    try:
        email = normalize_email(email)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    with SessionLocal() as db:
        account = db.get(AccountRow, email)
        if account is None:
            raise SystemExit('No browser-created Nexora account uses that email.')
        salt = secrets.token_bytes(16)
        account.salt = salt.hex()
        account.digest = password_digest(prompt_password(), salt)
        db.commit()
    print('Password saved. Restart the Nexora app to end existing sessions.')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--reset-user':
        reset_user(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit('Usage: python -m backend.app.local_account [--reset-user EMAIL]')
