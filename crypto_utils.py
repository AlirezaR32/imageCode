"""
crypto_utils.py

Password-based symmetric encryption for text messages that will be hidden
inside an image.

Design:
    - A random 16-byte salt is generated for every message.
    - PBKDF2-HMAC-SHA256 (390,000 iterations) turns the user's passphrase
      + salt into a 256-bit key.
    - Fernet (AES-128-CBC + HMAC-SHA256, from the `cryptography` package)
      encrypts the message with that key, so tampering or a wrong password
      is always detected instead of silently producing garbage text.
    - encrypt_message() returns  salt || fernet_token  as a single bytes
      object -- that's the exact blob stego_utils hides inside the photo.
"""

import os
import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
KDF_ITERATIONS = 390_000


def _derive_key(password: str, salt: bytes) -> bytes:
    """Turn a human passphrase + salt into a URL-safe base64 Fernet key."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    raw_key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw_key)


def encrypt_message(message: str, password: str) -> bytes:
    """
    Encrypt `message` with `password`.

    Returns:
        bytes: salt (16 bytes) followed by the Fernet token. This is the
        payload that gets embedded into the image.
    """
    salt = os.urandom(SALT_SIZE)
    key = _derive_key(password, salt)
    token = Fernet(key).encrypt(message.encode("utf-8"))
    return salt + token


def decrypt_message(payload: bytes, password: str) -> str:
    """
    Reverse of encrypt_message().

    Raises:
        ValueError: if the payload is malformed, the password is wrong, or
        the data was tampered with / corrupted.
    """
    if len(payload) <= SALT_SIZE:
        raise ValueError("Payload too short to contain a valid message.")

    salt, token = payload[:SALT_SIZE], payload[SALT_SIZE:]
    key = _derive_key(password, salt)

    try:
        plaintext = Fernet(key).decrypt(token)
    except InvalidToken:
        raise ValueError("Wrong password, or the image data is corrupted/tampered.")

    return plaintext.decode("utf-8")
