"""
StegAll – Image Steganography Module
Supports: LSB, PVD, DCT, Metadata hiding.
"""

import os
import struct
import logging
import numpy as np
from PIL import Image, PngImagePlugin
import cv2

logger = logging.getLogger(__name__)

DELIMITER = b"\x00\xFF\x00\xFF\x00\xFF\x00\xFE"


# ──────────────────────────────────────────────
# Helper utilities
# ──────────────────────────────────────────────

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
# LSB (PNG / BMP / TIFF)
# ──────────────────────────────────────────────

class LSBImageHide:
    """Embed payload into the least-significant bit of each colour channel."""

    def hide(self, cover_path: str, payload: bytes, output_path: str,
             bits: int = 1) -> str:
        img = Image.open(cover_path).convert("RGB")
        arr = np.array(img, dtype=np.uint8)

        data = payload + DELIMITER
        bits_list = _bytes_to_bits(data)

        capacity = arr.size * bits
        if len(bits_list) > capacity:
            raise ValueError(
                f"Payload too large: need {len(bits_list)} bits, "
                f"cover only fits {capacity}."
            )

        flat = arr.flatten()
        mask = 0xFF ^ ((1 << bits) - 1)

        for i, bit in enumerate(bits_list):
            flat[i] = (flat[i] & mask) | bit

        result = flat.reshape(arr.shape)
        out_img = Image.fromarray(result.astype(np.uint8))
        out_img.save(output_path)
        logger.info("LSB hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str, bits: int = 1) -> bytes:
        img = Image.open(stego_path).convert("RGB")
        arr = np.array(img, dtype=np.uint8)
        flat = arr.flatten()

        extracted_bits = []
        for px in flat:
            for b in range(bits - 1, -1, -1):
                extracted_bits.append((px >> b) & 1)

        raw = _bits_to_bytes(extracted_bits)
        idx = raw.find(DELIMITER)
        if idx == -1:
            raise ValueError("Delimiter not found – no LSB payload or wrong method.")
        return raw[:idx]


# ──────────────────────────────────────────────
# PVD (Pixel Value Differencing)
# ──────────────────────────────────────────────

class PVDImageHide:
    """Hide data using pixel-value differencing between adjacent pixel pairs."""

    _RANGES = [
        (0, 7, 3), (8, 15, 3), (16, 31, 4), (32, 63, 5),
        (64, 127, 6), (128, 255, 7),
    ]

    def _capacity(self, d: int) -> int:
        for lo, hi, bits in self._RANGES:
            if lo <= d <= hi:
                return bits
        return 0

    def _range_info(self, d: int):
        for lo, hi, bits in self._RANGES:
            if lo <= d <= hi:
                return lo, hi, bits
        return 0, 7, 3

    def hide(self, cover_path: str, payload: bytes, output_path: str) -> str:
        img = Image.open(cover_path).convert("L")
        arr = np.array(img, dtype=np.int32)
        h, w = arr.shape

        data = payload + DELIMITER
        bits_list = _bytes_to_bits(data)
        bit_idx = 0

        for row in range(h):
            col = 0
            while col < w - 1 and bit_idx < len(bits_list):
                p1, p2 = arr[row, col], arr[row, col + 1]
                d = abs(p1 - p2)
                _, _, n_bits = self._range_info(d)

                if bit_idx + n_bits > len(bits_list):
                    n_bits = len(bits_list) - bit_idx

                chunk = 0
                for b in bits_list[bit_idx: bit_idx + n_bits]:
                    chunk = (chunk << 1) | b
                bit_idx += n_bits

                lo, hi, _ = self._range_info(d)
                new_d = lo + chunk
                diff = new_d - d
                if p1 >= p2:
                    p1 = np.clip(p1 + (diff + 1) // 2, 0, 255)
                    p2 = np.clip(p2 - diff // 2, 0, 255)
                else:
                    p1 = np.clip(p1 - (diff + 1) // 2, 0, 255)
                    p2 = np.clip(p2 + diff // 2, 0, 255)

                arr[row, col], arr[row, col + 1] = p1, p2
                col += 2

        out_img = Image.fromarray(arr.astype(np.uint8))
        out_img.save(output_path)
        logger.info("PVD hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        img = Image.open(stego_path).convert("L")
        arr = np.array(img, dtype=np.int32)
        h, w = arr.shape

        bits_list = []
        for row in range(h):
            col = 0
            while col < w - 1:
                p1, p2 = arr[row, col], arr[row, col + 1]
                d = abs(p1 - p2)
                lo, _, n_bits = self._range_info(d)
                value = d - lo
                for b in range(n_bits - 1, -1, -1):
                    bits_list.append((value >> b) & 1)
                col += 2

        raw = _bits_to_bytes(bits_list)
        idx = raw.find(DELIMITER)
        if idx == -1:
            raise ValueError("PVD delimiter not found.")
        return raw[:idx]


# ──────────────────────────────────────────────
# DCT (JPEG coefficient manipulation)
# ──────────────────────────────────────────────

class DCTImageHide:
    """Embed data into AC DCT coefficients of JPEG blocks."""

    def hide(self, cover_path: str, payload: bytes, output_path: str) -> str:
        img = cv2.imread(cover_path, cv2.IMREAD_COLOR)
        if img is None:
            raise ValueError(f"Cannot open image: {cover_path}")

        img_float = np.float32(img)
        data = payload + DELIMITER
        bits_list = _bytes_to_bits(data)
        bit_idx = 0

        h, w, c = img_float.shape
        for ch in range(c):
            for row in range(0, h - 7, 8):
                for col in range(0, w - 7, 8):
                    if bit_idx >= len(bits_list):
                        break
                    block = img_float[row:row+8, col:col+8, ch]
                    dct_block = cv2.dct(block)
                    coeff = int(dct_block[4, 4])
                    if bits_list[bit_idx] == 1:
                        coeff = coeff | 1
                    else:
                        coeff = coeff & ~1
                    dct_block[4, 4] = float(coeff)
                    img_float[row:row+8, col:col+8, ch] = cv2.idct(dct_block)

                    bit_idx += 1

        out = np.clip(img_float, 0, 255).astype(np.uint8)
        cv2.imwrite(output_path, out, [cv2.IMWRITE_JPEG_QUALITY, 95])
        logger.info("DCT hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        img = cv2.imread(stego_path, cv2.IMREAD_COLOR)
        if img is None:
            raise ValueError(f"Cannot open image: {stego_path}")

        img_float = np.float32(img)
        bits_list = []
        h, w, c = img_float.shape

        for ch in range(c):
            for row in range(0, h - 7, 8):
                for col in range(0, w - 7, 8):
                    block = img_float[row:row+8, col:col+8, ch]
                    dct_block = cv2.dct(block)
                    coeff = int(dct_block[4, 4])
                    bits_list.append(coeff & 1)

        raw = _bits_to_bytes(bits_list)
        idx = raw.find(DELIMITER)
        if idx == -1:
            raise ValueError("DCT delimiter not found.")
        return raw[:idx]


# ──────────────────────────────────────────────
# Metadata hiding (PNG tEXt chunk)
# ──────────────────────────────────────────────

class MetadataImageHide:
    """Store data inside PNG metadata (tEXt chunk)."""

    KEY = "StegAll_Hidden"

    def hide(self, cover_path: str, payload: bytes, output_path: str) -> str:
        img = Image.open(cover_path)
        meta = PngImagePlugin.PngInfo()
        meta.add_text(self.KEY, payload.hex())
        img.save(output_path, "PNG", pnginfo=meta)
        logger.info("Metadata hide complete → %s", output_path)
        return output_path

    def extract(self, stego_path: str) -> bytes:
        img = Image.open(stego_path)
        text = img.info.get(self.KEY)
        if text is None:
            raise ValueError("No StegAll metadata payload found.")
        return bytes.fromhex(text)
