"""
PromptSafe - Encryption Module
Provides Fernet (AES-128-CBC + HMAC-SHA256) symmetric encryption and decryption for at-rest SQLite storage.
"""

import base64
import os
import logging
import time
from pathlib import Path
from typing import Optional, Union
from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger("promptsafe.encryption")

# Default key file location within backend directory
DEFAULT_KEY_PATH = Path(__file__).parent / ".encryption_key"

_cached_fernet: Optional[Fernet] = None
_cached_key_path: Optional[Path] = None


def get_or_create_key(key_path: Optional[Union[str, Path]] = None) -> bytes:
    """
    Retrieve existing Fernet key from disk or generate and persist a new one.
    Returns the 32-byte URL-safe base64-encoded key.
    """
    path = Path(key_path) if key_path else Path(os.getenv("PROMPTSAFE_KEY_FILE", DEFAULT_KEY_PATH))
    return _load_or_create(path)


def _read_key(path: Path) -> bytes:
    key = path.read_bytes().strip()
    # Explicit check: cryptography 51 accepts unpadded keys, so Fernet(key) alone no longer rejects them.
    if len(key) != 44 or len(base64.urlsafe_b64decode(key)) != 32:
        raise ValueError("key must be 44 url-safe base64 chars encoding 32 bytes")
    Fernet(key)
    return key


def _load_or_create(path: Path) -> bytes:
    # Creation uses O_CREAT|O_EXCL with mode 0600: exactly one thread/process wins the race and
    # the file never exists with looser permissions, so no lock is needed. Losers (and later
    # starts) read the file; it may still be half-written by the winner, hence the retry.
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        logger.info(f"Generated new Fernet encryption key at {path}")
        return key

    for attempt in range(10):
        try:
            return _read_key(path)
        except ValueError as e:
            if attempt == 9:
                # Never regenerate silently: a new key would make every stored log unreadable.
                raise RuntimeError(f"Encryption key file {path} is corrupt; refusing to start. "
                                   f"Restore it from backup (do not delete it unless old logs are disposable).") from e
            time.sleep(0.05)  # possibly still being written by another process


def get_fernet(key_path: Optional[Union[str, Path]] = None) -> Fernet:
    """
    Retrieve or initialize the cached Fernet cipher instance.
    """
    global _cached_fernet, _cached_key_path
    target_path = Path(key_path) if key_path else Path(os.getenv("PROMPTSAFE_KEY_FILE", DEFAULT_KEY_PATH))

    if _cached_fernet is None or _cached_key_path != target_path:
        key = get_or_create_key(target_path)
        _cached_fernet = Fernet(key)
        _cached_key_path = target_path

    return _cached_fernet


def encrypt_text(plaintext: Optional[str], key_path: Optional[Union[str, Path]] = None) -> Optional[str]:
    """
    Encrypt plaintext string using Fernet (AES-128-CBC + HMAC-SHA256).
    Handles None and empty strings gracefully.
    """
    if plaintext is None:
        return None
    if plaintext == "":
        return ""

    try:
        fernet = get_fernet(key_path)
        data_bytes = str(plaintext).encode("utf-8")
        encrypted_bytes = fernet.encrypt(data_bytes)
        return encrypted_bytes.decode("utf-8")
    except Exception as e:
        logger.error(f"Encryption error: {e}", exc_info=True)
        raise


def decrypt_text(encrypted: Optional[str], key_path: Optional[Union[str, Path]] = None) -> Optional[str]:
    """
    Decrypt Fernet (AES-128-CBC + HMAC-SHA256) encrypted base64 string.
    Handles None, empty strings, and corrupted ciphertext tokens gracefully without crashing.
    """
    if encrypted is None:
        return None
    if encrypted == "":
        return ""

    try:
        fernet = get_fernet(key_path)
        encrypted_bytes = str(encrypted).strip().encode("utf-8")
        decrypted_bytes = fernet.decrypt(encrypted_bytes)
        return decrypted_bytes.decode("utf-8")
    except InvalidToken:
        logger.warning("Decryption failed: Invalid token or mismatched key.")
        return "[ŞİFRE ÇÖZÜLEMEDİ / DECRYPTION_FAILED]"
    except Exception as e:
        logger.error(f"Decryption error: {e}")
        return f"[DECRYPT_ERROR: {str(e)}]"
