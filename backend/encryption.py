"""
PromptSafe - Encryption Module
Provides Fernet (AES-128-CBC + HMAC-SHA256) symmetric encryption and decryption for at-rest SQLite storage.
"""

import os
import logging
import threading
from pathlib import Path
from typing import Optional, Union
from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger("promptsafe.encryption")

# Default key file location within backend directory
DEFAULT_KEY_PATH = Path(__file__).parent / ".encryption_key"

_cached_fernet: Optional[Fernet] = None
_cached_key_path: Optional[Path] = None
# Serializes key creation: without it, concurrent first requests could read a half-written key file.
_key_lock = threading.Lock()


def get_or_create_key(key_path: Optional[Union[str, Path]] = None) -> bytes:
    """
    Retrieve existing Fernet key from disk or generate and persist a new one.
    Returns the 32-byte URL-safe base64-encoded key.
    """
    path = Path(key_path) if key_path else Path(os.getenv("PROMPTSAFE_KEY_FILE", DEFAULT_KEY_PATH))
    with _key_lock:
        return _load_or_create(path)


def _load_or_create(path: Path) -> bytes:
    if path.is_file():
        key = path.read_bytes().strip()
        try:
            Fernet(key)  # validates length (44 base64 chars = 32 raw bytes) and encoding
        except ValueError as e:
            # Never regenerate silently: a new key would make every stored log unreadable.
            raise RuntimeError(f"Encryption key file {path} is corrupt; refusing to start. "
                               f"Restore it from backup (do not delete it unless old logs are disposable).") from e
        return key

    # Generate new key
    key = Fernet.generate_key()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write to a temp file and rename, so a reader never sees a partially written key.
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(key)
        os.replace(tmp, path)
        # Attempt to restrict file permissions on POSIX systems (chmod 600)
        try:
            os.chmod(path, 0o600)
        except (AttributeError, PermissionError, OSError):
            pass
        logger.info(f"Generated new Fernet encryption key at {path}")
    except Exception as e:
        logger.error(f"Failed to persist encryption key to {path}: {e}")
        raise

    return key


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
