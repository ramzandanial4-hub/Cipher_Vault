"""AES-256-GCM encryption and key helpers. Pure Python (no Django), easy to test.

Layout of an encrypted file:

    [ 4 bytes "SFE1" ] [ 12 bytes nonce ] [ ciphertext ... ] [ 16 bytes GCM tag ]

Files are processed in small chunks, so a large file is never fully loaded into RAM.
The "cryptography" library does all of the cryptographic work.
"""
import base64
import hashlib
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b"SFE1"
KEY_SIZE = 32  # 32 bytes = 256 bits
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + NONCE_SIZE
OVERHEAD = HEADER_SIZE + TAG_SIZE  # extra bytes in an encrypted file
CHUNK_SIZE = 64 * 1024


class DecryptionError(Exception):
    """Wrong key, damaged file or modified file."""


# ---------- Keys ----------

def generate_key():
    """Return 32 cryptographically secure random bytes."""
    return secrets.token_bytes(KEY_SIZE)


def key_to_text(key):
    """32 raw bytes -> 44 character Base64 text that a user can copy."""
    return base64.b64encode(key).decode("ascii")


def text_to_key(text):
    """Base64 text -> 32 raw bytes. The error message never repeats the input."""
    try:
        key = base64.b64decode(str(text).strip(), validate=True)
    except ValueError:
        key = b""
    if len(key) != KEY_SIZE:
        raise DecryptionError("Invalid key. An AES-256 key is 44 Base64 characters.")
    return key


def fingerprint(key):
    """A one-way identifier of a key. The key cannot be recovered from it."""
    return hashlib.sha256(b"sfe-key-id" + key).hexdigest()[:32]


# ---------- Encryption ----------

def encrypt_stream(source, target, key):
    """Encrypt the open file `source` into the open file `target`. Returns (nonce, tag)."""
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 needs a 32 byte key.")

    # A new random nonce for EVERY encryption. Reusing a nonce with the same key
    # would completely break the security of GCM.
    nonce = secrets.token_bytes(NONCE_SIZE)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(MAGIC)  # protect the header too

    target.write(MAGIC + nonce)
    while chunk := source.read(CHUNK_SIZE):
        target.write(encryptor.update(chunk))
    target.write(encryptor.finalize())
    target.write(encryptor.tag)
    return nonce, encryptor.tag


def read_nonce(source):
    """Check that `source` looks like a file made by this system and return its nonce.

    This does NOT prove the file is unmodified: only decrypt_stream() can do that.
    """
    total_size = source.seek(0, os.SEEK_END)
    source.seek(0)
    magic = source.read(len(MAGIC))
    nonce = source.read(NONCE_SIZE)
    source.seek(0)
    if magic != MAGIC:
        raise DecryptionError("This is not an encrypted file created by this system.")
    if total_size < OVERHEAD:
        raise DecryptionError("The encrypted file is incomplete or corrupted.")
    return nonce


def decrypt_stream(source, target, key):
    """Decrypt `source` into `target`. Returns the SHA-256 of the plaintext.

    IMPORTANT: GCM can only check the tag after the last byte. So `target` must be a
    private temporary file, and nothing may be given to the user if this fails.
    """
    if len(key) != KEY_SIZE:
        raise DecryptionError("AES-256 needs a 32 byte key.")
    nonce = read_nonce(source)

    total_size = source.seek(0, os.SEEK_END)
    source.seek(-TAG_SIZE, os.SEEK_END)
    tag = source.read(TAG_SIZE)
    source.seek(HEADER_SIZE)

    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    decryptor.authenticate_additional_data(MAGIC)
    digest = hashlib.sha256()

    remaining = total_size - OVERHEAD
    while remaining > 0:
        chunk = source.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise DecryptionError("The encrypted file could not be read completely.")
        remaining -= len(chunk)
        plain = decryptor.update(chunk)
        digest.update(plain)
        target.write(plain)

    try:
        decryptor.finalize()  # verifies the authentication tag
    except InvalidTag:
        target.seek(0)
        target.truncate()  # erase the unverified output
        raise DecryptionError("Authentication failed: wrong key or modified file.") from None
    return digest.hexdigest()
