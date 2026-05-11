"""
StegAll – Text Steganography Module
Methods: Zero-width characters, Unicode tricks, Whitespace encoding.
"""

import logging

logger = logging.getLogger(__name__)

# Zero-width characters used to encode binary
ZWC_0 = "\u200B"   # Zero Width Space  → 0
ZWC_1 = "\u200C"   # Zero Width Non-Joiner → 1
DELIM = "\u200D"   # Zero Width Joiner  → delimiter


def _bytes_to_zwc(data: bytes) -> str:
    """Convert bytes to zero-width character string."""
    chars = []
    for byte in data:
        for i in range(7, -1, -1):
            chars.append(ZWC_1 if (byte >> i) & 1 else ZWC_0)
    chars.append(DELIM)
    return "".join(chars)


def _zwc_to_bytes(zwc: str) -> bytes:
    bits = []
    for ch in zwc:
        if ch == DELIM:
            break
        elif ch == ZWC_1:
            bits.append(1)
        elif ch == ZWC_0:
            bits.append(0)

    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


class ZeroWidthHide:
    """Embed payload using zero-width Unicode characters after first word."""

    def hide(self, cover_text: str, payload: bytes, output_path: str) -> str:
        zwc_payload = _bytes_to_zwc(payload)
        # Insert zero-width chars after the first word
        words = cover_text.split(" ", 1)
        if len(words) == 1:
            stego_text = words[0] + zwc_payload
        else:
            stego_text = words[0] + zwc_payload + " " + words[1]

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(stego_text)

        logger.info("Zero-width hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        with open(stego_path, "r", encoding="utf-8") as f:
            text = f.read()

        zwc_chars = ""
        for ch in text:
            if ch in (ZWC_0, ZWC_1, DELIM):
                zwc_chars += ch
                if ch == DELIM:
                    break

        if not zwc_chars:
            raise ValueError("No zero-width payload found.")
        return _zwc_to_bytes(zwc_chars)


class WhitespaceHide:
    """
    Whitespace steganography: encode payload as tab/space sequences
    appended to each line.
    """
    SPACE = " "
    TAB   = "\t"

    def hide(self, cover_text: str, payload: bytes, output_path: str) -> str:
        bits = []
        for byte in payload:
            for i in range(7, -1, -1):
                bits.append((byte >> i) & 1)

        lines = cover_text.splitlines()
        if len(bits) > len(lines):
            raise ValueError(
                f"Cover text too short ({len(lines)} lines) for "
                f"{len(bits)} bits of payload."
            )

        out_lines = []
        for i, line in enumerate(lines):
            line = line.rstrip()
            if i < len(bits):
                line += self.TAB if bits[i] else self.SPACE
            out_lines.append(line)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(out_lines))

        logger.info("Whitespace hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        with open(stego_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        bits = []
        for line in lines:
            if line.endswith("\t\n") or line.endswith("\t"):
                bits.append(1)
            elif line.endswith(" \n") or line.endswith(" "):
                bits.append(0)

        out = bytearray()
        for i in range(0, len(bits) - 7, 8):
            byte = 0
            for j in range(8):
                byte = (byte << 1) | bits[i + j]
            out.append(byte)
        return bytes(out)
