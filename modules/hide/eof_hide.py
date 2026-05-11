"""
StegAll – EOF / File Append Steganography Module
Appends encrypted payload after the normal end of the file.
"""

import os
import logging
import struct

logger = logging.getLogger(__name__)

MAGIC_START = b"STEGALL_EOF_START_MAGIC_7F3A"
MAGIC_END   = b"STEGALL_EOF_END_MAGIC_9B2C"


class EOFHide:
    """
    Append hidden data after the file content.
    Format: <original file> + MAGIC_START + 4-byte length + payload + MAGIC_END
    """

    def hide(self, cover_path: str, payload: bytes, output_path: str) -> str:
        import shutil
        shutil.copy2(cover_path, output_path)

        length = struct.pack(">I", len(payload))

        with open(output_path, "ab") as f:
            f.write(MAGIC_START)
            f.write(length)
            f.write(payload)
            f.write(MAGIC_END)

        logger.info("EOF hide complete → %s  (%d bytes appended)",
                    output_path, len(payload))
        return output_path

    def extract(self, stego_path: str) -> bytes:
        with open(stego_path, "rb") as f:
            data = f.read()

        start_idx = data.rfind(MAGIC_START)
        if start_idx == -1:
            raise ValueError("EOF MAGIC_START not found – no EOF payload.")

        after_start = start_idx + len(MAGIC_START)
        length = struct.unpack(">I", data[after_start: after_start + 4])[0]
        payload = data[after_start + 4: after_start + 4 + length]

        end_idx = after_start + 4 + length
        end_marker = data[end_idx: end_idx + len(MAGIC_END)]
        if end_marker != MAGIC_END:
            logger.warning("EOF MAGIC_END mismatch – data may be corrupted.")

        logger.info("EOF extract: recovered %d bytes", len(payload))
        return payload

    def detect(self, path: str) -> dict:
        """Return detection result for appended data."""
        result = {"detected": False, "extra_bytes": 0, "method": "EOF Append"}
        with open(path, "rb") as f:
            data = f.read()

        idx = data.rfind(MAGIC_START)
        if idx != -1:
            result["detected"] = True
            result["extra_bytes"] = len(data) - idx
            result["confidence"] = 99
        return result
