"""Create or reset the single account for a local Nexora installation."""

import hashlib
import json
import os
import secrets
from getpass import getpass
from pathlib import Path
from tempfile import NamedTemporaryFile

ACCOUNT_PATH = Path(__file__).resolve().parents[2] / 'data' / 'local' / 'account.json'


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


def main() -> None:
    print('Set up your Nexora account. Restart the server after a password reset.')
    email = input('Email: ').strip().lower()
    if len(email) > 254 or email.count('@') != 1 or not all(email.split('@')) or any(c.isspace() for c in email):
        raise SystemExit('Enter a valid email address.')
    password = getpass('Password (at least 12 characters): ')
    if not 12 <= len(password) <= 128 or password != getpass('Confirm password: '):
        raise SystemExit('Use 12–128 characters and enter the same password twice.')
    write_account(ACCOUNT_PATH, email, password)
    print('Local account saved.')


if __name__ == '__main__':
    main()
