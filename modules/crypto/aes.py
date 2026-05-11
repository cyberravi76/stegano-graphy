"""
StegAll - AES-256 Encryption Module
Handles encryption and decryption of payloads before hiding.
"""

import os
import hashlib
import base64
import logging
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

logger = logging.getLogger(__name__)

MAGIC_HEADER = b"STEGALL_ENC_V1:"


class AESCipher:
    """AES-256-CBC encryption/decryption with PBKDF2 key derivation."""

    KEY_SIZE = 32      # 256 bits
    BLOCK_SIZE = 16    # AES block size
    ITERATIONS = 200000

    def __init__(self, password: str):
        self.password = password.encode("utf-8")

    def _derive_key(self, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            self.password,
            salt,
            self.ITERATIONS,
            dklen=self.KEY_SIZE,
        )

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt plaintext bytes and return base64-encoded ciphertext with header."""
        try:
            salt = get_random_bytes(16)
            iv = get_random_bytes(self.BLOCK_SIZE)
            key = self._derive_key(salt)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            ciphertext = cipher.encrypt(pad(plaintext, self.BLOCK_SIZE))
            payload = salt + iv + ciphertext
            encoded = base64.b64encode(payload)
            result = MAGIC_HEADER + encoded
            logger.debug("AES encryption successful, output size: %d bytes", len(result))
            return result
        except Exception as e:
            logger.error("AES encryption failed: %s", e)
            raise

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt data previously encrypted by this class."""
        try:
            if data.startswith(MAGIC_HEADER):
                data = data[len(MAGIC_HEADER):]
            payload = base64.b64decode(data)
            salt = payload[:16]
            iv = payload[16:32]
            ciphertext = payload[32:]
            key = self._derive_key(salt)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            plaintext = unpad(cipher.decrypt(ciphertext), self.BLOCK_SIZE)
            logger.debug("AES decryption successful, output size: %d bytes", len(plaintext))
            return plaintext
        except Exception as e:
            logger.error("AES decryption failed: %s", e)
            raise ValueError("Decryption failed – wrong password or corrupted data.") from e

    @staticmethod
    def is_encrypted(data: bytes) -> bool:
        """Check if data carries the StegAll encryption header."""
        return data.startswith(MAGIC_HEADER)


def secure_delete(path: str) -> None:
    """Overwrite file with random bytes then delete it."""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(os.urandom(size))
            f.flush()
        os.remove(path)
        logger.info("Secure-deleted: %s", path)
    except Exception as e:
        logger.warning("Secure delete failed for %s: %s", path, e)
        try:
            os.remove(path)
        except Exception:
            pass


def compute_hashes(path: str) -> dict:
    """Return MD5 and SHA-256 hashes of a file."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha256.update(chunk)
        return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}
    except Exception as e:
        logger.error("Hash computation failed for %s: %s", path, e)
        return {"md5": "error", "sha256": "error"}
