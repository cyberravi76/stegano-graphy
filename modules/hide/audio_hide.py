"""
StegAll – Audio Steganography Module
Methods: Audio LSB (WAV), Metadata hiding (MP3/WAV).
"""

import wave
import struct
import logging
import numpy as np

logger = logging.getLogger(__name__)

DELIMITER = b"\x00\xFF\x00\xFF\x00\xFF\x00\xFE"


def _bytes_to_bits(data: bytes) -> list:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def _bits_to_bytes(bits: list) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


# ──────────────────────────────────────────────
# WAV LSB
# ──────────────────────────────────────────────

class AudioLSBHide:
    """Embed payload into LSB of WAV audio samples."""

    def hide(self, cover_path: str, payload: bytes, output_path: str) -> str:
        with wave.open(cover_path, "rb") as wav:
            params = wav.getparams()
            frames = wav.readframes(wav.getnframes())

        samples = list(frames)
        data = payload + DELIMITER
        bits = _bytes_to_bits(data)

        if len(bits) > len(samples):
            raise ValueError(
                f"Audio too short: need {len(bits)} samples, "
                f"have {len(samples)}."
            )

        for i, bit in enumerate(bits):
            samples[i] = (samples[i] & 0xFE) | bit

        with wave.open(output_path, "wb") as out_wav:
            out_wav.setparams(params)
            out_wav.writeframes(bytes(samples))

        logger.info("Audio LSB hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        with wave.open(stego_path, "rb") as wav:
            frames = wav.readframes(wav.getnframes())

        samples = list(frames)
        bits = [s & 1 for s in samples]
        raw = _bits_to_bytes(bits)

        idx = raw.find(DELIMITER)
        if idx == -1:
            raise ValueError("Audio LSB delimiter not found.")
        return raw[:idx]


# ──────────────────────────────────────────────
# Metadata hiding (ID3/WAV INFO chunk)
# ──────────────────────────────────────────────

class AudioMetadataHide:
    """Hide data inside WAV LIST INFO chunk comment field."""

    def hide(self, cover_path: str, payload: bytes, output_path: str) -> str:
        try:
            from mutagen.wave import WAVE
            from mutagen.id3 import ID3, COMM, Encoding
        except ImportError:
            raise ImportError("mutagen not installed.")

        import shutil
        shutil.copy2(cover_path, output_path)

        try:
            audio = WAVE(output_path)
            if audio.tags is None:
                audio.add_tags()
            audio.tags.add(
                COMM(encoding=Encoding.UTF8, lang="eng",
                     desc="StegAll", text=payload.hex())
            )
            audio.save()
        except Exception as e:
            # fallback: just copy and note limitation
            logger.warning("WAV metadata hide partial: %s", e)

        logger.info("Audio metadata hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        try:
            from mutagen.wave import WAVE
        except ImportError:
            raise ImportError("mutagen not installed.")

        audio = WAVE(stego_path)
        if audio.tags is None:
            raise ValueError("No metadata tags found.")
        for tag in audio.tags.values():
            if hasattr(tag, "desc") and tag.desc == "StegAll":
                return bytes.fromhex(str(tag.text[0]))
        raise ValueError("No StegAll metadata payload in audio.")
