"""
StegAll – Audio / Text / File Detection Modules
"""

import os
import math
import logging
import numpy as np
from pathlib import Path

logger = logging.getLogger(__name__)

ZWC_SET = {"\u200B", "\u200C", "\u200D", "\uFEFF"}

MAGIC_SIGNATURES = {
    b"\xFF\xD8\xFF": "JPEG",
    b"\x89PNG":      "PNG",
    b"BM":           "BMP",
    b"RIFF":         "WAV/AVI",
    b"ID3":          "MP3",
    b"PK\x03\x04":  "ZIP/DOCX/XLSX",
    b"%PDF":         "PDF",
    b"GIF8":         "GIF",
}


# ─────────────────────────────────────────────────────────────────────────────
# AUDIO DETECTION
# ─────────────────────────────────────────────────────────────────────────────

class AudioDetector:
    def analyze(self, path: str) -> dict:
        results = {
            "file": path,
            "techniques": {},
            "suspicion_score": 0,
            "verdict": "Clean",
            "suspected_method": "None",
        }

        ext = Path(path).suffix.lower()

        if ext == ".wav":
            self._analyze_wav(path, results)
        else:
            results["techniques"]["Format"] = {
                "score": 10,
                "detail": "Non-WAV audio: limited analysis available.",
            }

        self._check_eof(path, results)

        scores = [v.get("score", 0) for v in results["techniques"].values()]
        avg = float(np.mean(scores)) if scores else 0
        results["suspicion_score"] = round(avg, 1)
        results["verdict"] = (
            "Highly Suspicious" if avg >= 70 else
            "Suspicious" if avg >= 40 else "Clean"
        )
        return results

    def _analyze_wav(self, path: str, results: dict):
        import wave
        try:
            with wave.open(path, "rb") as wav:
                frames = wav.readframes(wav.getnframes())
                samples = np.frombuffer(frames, dtype=np.uint8)

            # LSB distribution
            lsbs = samples & 1
            ratio = float(np.mean(lsbs))
            dev = abs(ratio - 0.5)
            lsb_score = max(0, 100 - dev * 600)
            results["techniques"]["Audio LSB"] = {
                "score": round(lsb_score, 1),
                "ones_ratio": round(ratio, 4),
                "detail": f"LSB ones ratio: {ratio:.4f}",
            }

            # Noise floor
            vals = samples.astype(float)
            noise = float(np.std(vals % 4))
            noise_score = min(100, noise * 30)
            results["techniques"]["Noise Floor"] = {
                "score": round(noise_score, 1),
                "noise_std": round(noise, 4),
                "detail": f"Low-bit noise std: {noise:.4f}",
            }
        except Exception as e:
            results["techniques"]["WAV Parse"] = {
                "score": 0,
                "detail": f"WAV parse error: {e}",
            }

    def _check_eof(self, path: str, results: dict):
        from modules.hide.eof_hide import EOFHide, MAGIC_START
        try:
            with open(path, "rb") as f:
                data = f.read()
            idx = data.rfind(MAGIC_START)
            if idx != -1:
                results["techniques"]["EOF Append"] = {
                    "score": 95,
                    "detail": f"StegAll EOF marker found at offset {idx}",
                }
            else:
                results["techniques"]["EOF Append"] = {
                    "score": 0,
                    "detail": "No EOF append marker detected.",
                }
        except Exception as e:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# TEXT DETECTION
# ─────────────────────────────────────────────────────────────────────────────

class TextDetector:
    def analyze(self, path: str) -> dict:
        results = {
            "file": path,
            "techniques": {},
            "suspicion_score": 0,
            "verdict": "Clean",
            "suspected_method": "None",
        }

        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except Exception as e:
            results["error"] = str(e)
            return results

        # Zero-width character check
        zwc_count = sum(1 for ch in text if ch in ZWC_SET)
        zwc_score = min(100, zwc_count * 10)
        results["techniques"]["Zero-Width Chars"] = {
            "score": zwc_score,
            "count": zwc_count,
            "detail": f"Found {zwc_count} zero-width characters",
        }

        # Whitespace irregularity
        lines = text.splitlines()
        tab_ends = sum(1 for l in lines if l.endswith("\t"))
        space_ends = sum(1 for l in lines if l.endswith(" "))
        ws_total = tab_ends + space_ends
        ws_score = min(100, ws_total * 5)
        results["techniques"]["Whitespace Stego"] = {
            "score": ws_score,
            "trailing_tabs": tab_ends,
            "trailing_spaces": space_ends,
            "detail": f"Trailing tabs: {tab_ends}, trailing spaces: {space_ends}",
        }

        # Unicode trick detection
        unusual = [ch for ch in text if ord(ch) > 127 and ch not in ZWC_SET
                   and not ch.isalpha() and not ch.isdigit()]
        uni_score = min(100, len(unusual) * 5)
        results["techniques"]["Unicode Tricks"] = {
            "score": uni_score,
            "unusual_chars": len(unusual),
            "detail": f"Unusual Unicode chars: {len(unusual)}",
        }

        scores = [v.get("score", 0) for v in results["techniques"].values()]
        avg = float(np.mean(scores)) if scores else 0
        results["suspicion_score"] = round(avg, 1)

        if avg >= 70:
            results["verdict"] = "Highly Suspicious"
            results["suspected_method"] = "Zero-Width / Whitespace Steganography"
        elif avg >= 40:
            results["verdict"] = "Suspicious"
        else:
            results["verdict"] = "Clean"

        return results


# ─────────────────────────────────────────────────────────────────────────────
# GENERIC FILE DETECTION
# ─────────────────────────────────────────────────────────────────────────────

class FileDetector:
    def analyze(self, path: str) -> dict:
        results = {
            "file": path,
            "techniques": {},
            "suspicion_score": 0,
            "verdict": "Clean",
            "suspected_method": "None",
        }

        try:
            with open(path, "rb") as f:
                data = f.read()
        except Exception as e:
            results["error"] = str(e)
            return results

        # 1. Magic byte check
        magic_ok = False
        for sig, name in MAGIC_SIGNATURES.items():
            if data.startswith(sig):
                magic_ok = True
                results["techniques"]["Magic Bytes"] = {
                    "score": 0,
                    "detail": f"Valid signature: {name}",
                }
                break
        if not magic_ok:
            results["techniques"]["Magic Bytes"] = {
                "score": 60,
                "detail": "File signature does not match a known type.",
            }

        # 2. EOF append
        from modules.hide.eof_hide import MAGIC_START
        eof_idx = data.rfind(MAGIC_START)
        if eof_idx != -1:
            eof_score = 95
            eof_detail = f"StegAll EOF marker at offset {eof_idx}"
        else:
            # Generic trailing non-null check
            trimmed = data.rstrip(b"\x00")
            extra = len(data) - len(trimmed)
            eof_score = min(80, extra // 10)
            eof_detail = f"Trailing null bytes: {extra}"
        results["techniques"]["EOF / Appended Data"] = {
            "score": eof_score,
            "detail": eof_detail,
        }

        # 3. Entropy analysis (block-based)
        block_size = 512
        entropies = []
        for i in range(0, len(data), block_size):
            block = data[i:i+block_size]
            if len(block) < 2:
                continue
            vals, counts = np.unique(list(block), return_counts=True)
            probs = counts / counts.sum()
            ent = -float(np.sum(probs * np.log2(probs + 1e-12)))
            entropies.append(ent)

        if entropies:
            max_ent = max(entropies)
            spike_score = min(100, max_ent * 12)
        else:
            spike_score = 0

        results["techniques"]["Entropy Spike"] = {
            "score": round(spike_score, 1),
            "max_block_entropy": round(max(entropies) if entropies else 0, 3),
            "detail": f"Max block entropy: {max(entropies) if entropies else 0:.3f} / 8.0",
        }

        scores = [v.get("score", 0) for v in results["techniques"].values()]
        avg = float(np.mean(scores)) if scores else 0
        results["suspicion_score"] = round(avg, 1)

        if avg >= 70:
            results["verdict"] = "Highly Suspicious"
            results["suspected_method"] = "EOF Append / Entropy Anomaly"
        elif avg >= 40:
            results["verdict"] = "Suspicious"
        else:
            results["verdict"] = "Clean"

        return results


# ─────────────────────────────────────────────────────────────────────────────
# DISPATCHER
# ─────────────────────────────────────────────────────────────────────────────

def auto_detect(path: str) -> dict:
    """Choose the right detector based on file extension."""
    ext = Path(path).suffix.lower()

    if ext in (".png", ".bmp", ".jpg", ".jpeg", ".tiff", ".tif", ".gif"):
        from modules.detect.image_detect import ImageDetector
        return ImageDetector().analyze(path)
    elif ext in (".wav", ".mp3", ".flac", ".ogg"):
        return AudioDetector().analyze(path)
    elif ext in (".txt",):
        return TextDetector().analyze(path)
    else:
        return FileDetector().analyze(path)
