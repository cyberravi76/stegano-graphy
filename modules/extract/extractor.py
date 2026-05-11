"""
StegAll – Universal Extractor Module
Auto-detects steganography method and extracts payload.
"""

import os
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class UniversalExtractor:
    """
    Try multiple extraction methods on a given file and return the first
    successful result.
    """

    def __init__(self, password: str = ""):
        self.password = password

    # ── Image ──────────────────────────────────────────────────────────────

    def _try_image_lsb(self, path: str) -> bytes | None:
        try:
            from modules.hide.image_hide import LSBImageHide
            return LSBImageHide().extract(path)
        except Exception as e:
            logger.debug("Image LSB extract failed: %s", e)
            return None

    def _try_image_pvd(self, path: str) -> bytes | None:
        try:
            from modules.hide.image_hide import PVDImageHide
            return PVDImageHide().extract(path)
        except Exception as e:
            logger.debug("Image PVD extract failed: %s", e)
            return None

    def _try_image_dct(self, path: str) -> bytes | None:
        try:
            from modules.hide.image_hide import DCTImageHide
            return DCTImageHide().extract(path)
        except Exception as e:
            logger.debug("Image DCT extract failed: %s", e)
            return None

    def _try_image_metadata(self, path: str) -> bytes | None:
        try:
            from modules.hide.image_hide import MetadataImageHide
            return MetadataImageHide().extract(path)
        except Exception as e:
            logger.debug("Image metadata extract failed: %s", e)
            return None

    # ── Audio ──────────────────────────────────────────────────────────────

    def _try_audio_lsb(self, path: str) -> bytes | None:
        try:
            from modules.hide.audio_hide import AudioLSBHide
            return AudioLSBHide().extract(path)
        except Exception as e:
            logger.debug("Audio LSB extract failed: %s", e)
            return None

    def _try_audio_meta(self, path: str) -> bytes | None:
        try:
            from modules.hide.audio_hide import AudioMetadataHide
            return AudioMetadataHide().extract(path)
        except Exception as e:
            logger.debug("Audio metadata extract failed: %s", e)
            return None

    # ── Text ───────────────────────────────────────────────────────────────

    def _try_text_zwc(self, path: str) -> bytes | None:
        try:
            from modules.hide.text_hide import ZeroWidthHide
            return ZeroWidthHide().extract(path)
        except Exception as e:
            logger.debug("Text ZWC extract failed: %s", e)
            return None

    def _try_text_whitespace(self, path: str) -> bytes | None:
        try:
            from modules.hide.text_hide import WhitespaceHide
            return WhitespaceHide().extract(path)
        except Exception as e:
            logger.debug("Text whitespace extract failed: %s", e)
            return None

    # ── EOF ────────────────────────────────────────────────────────────────

    def _try_eof(self, path: str) -> bytes | None:
        try:
            from modules.hide.eof_hide import EOFHide
            return EOFHide().extract(path)
        except Exception as e:
            logger.debug("EOF extract failed: %s", e)
            return None

    # ── Decrypt if needed ──────────────────────────────────────────────────

    def _maybe_decrypt(self, raw: bytes) -> bytes:
        from modules.crypto.aes import AESCipher, MAGIC_HEADER
        if raw.startswith(MAGIC_HEADER) and self.password:
            try:
                cipher = AESCipher(self.password)
                return cipher.decrypt(raw)
            except Exception as e:
                logger.warning("Decryption failed: %s", e)
                raise ValueError("Wrong password or corrupted encrypted payload.")
        return raw

    # ── Public API ─────────────────────────────────────────────────────────

    def extract(self, path: str, method: str = "auto") -> dict:
        """
        Attempt extraction.

        Returns dict with keys:
          - success (bool)
          - method (str)
          - payload (bytes)
          - error (str)
        """
        ext = Path(path).suffix.lower()

        method_map = {
            "image_lsb":       self._try_image_lsb,
            "image_pvd":       self._try_image_pvd,
            "image_dct":       self._try_image_dct,
            "image_metadata":  self._try_image_metadata,
            "audio_lsb":       self._try_audio_lsb,
            "audio_metadata":  self._try_audio_meta,
            "text_zwc":        self._try_text_zwc,
            "text_whitespace": self._try_text_whitespace,
            "eof":             self._try_eof,
        }

        if method != "auto" and method in method_map:
            raw = method_map[method](path)
            if raw:
                try:
                    payload = self._maybe_decrypt(raw)
                    return {"success": True, "method": method,
                            "payload": payload, "error": ""}
                except Exception as e:
                    return {"success": False, "method": method,
                            "payload": b"", "error": str(e)}
            return {"success": False, "method": method,
                    "payload": b"", "error": "No payload found with specified method."}

        # Auto mode – try methods based on extension
        if ext in (".png", ".bmp", ".tiff", ".tif"):
            order = ["image_lsb", "image_pvd", "image_metadata", "eof"]
        elif ext in (".jpg", ".jpeg"):
            order = ["image_dct", "image_lsb", "image_metadata", "eof"]
        elif ext in (".wav"):
            order = ["audio_lsb", "audio_metadata", "eof"]
        elif ext in (".mp3",):
            order = ["audio_metadata", "eof"]
        elif ext in (".txt",):
            order = ["text_zwc", "text_whitespace"]
        else:
            order = ["eof", "image_lsb", "audio_lsb", "text_zwc"]

        for m in order:
            raw = method_map[m](path)
            if raw and len(raw) > 0:
                try:
                    payload = self._maybe_decrypt(raw)
                    logger.info("Extraction success via %s from %s", m, path)
                    return {"success": True, "method": m,
                            "payload": payload, "error": ""}
                except Exception as e:
                    return {"success": False, "method": m,
                            "payload": b"", "error": str(e)}

        return {
            "success": False,
            "method": "none",
            "payload": b"",
            "error": "No hidden payload detected with any method.",
        }
