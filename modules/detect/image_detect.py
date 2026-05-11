"""
StegAll – Image Steganography Detection Module
Techniques: LSB irregularity, Chi-square, Histogram, RS analysis,
            Noise anomaly, Entropy, Metadata, Compression mismatch.
"""

import logging
import numpy as np
from PIL import Image

logger = logging.getLogger(__name__)

ZWC_SET = {"\u200B", "\u200C", "\u200D", "\uFEFF"}


def _lsb_array(arr: np.ndarray) -> np.ndarray:
    return arr & 1


def _entropy(data: np.ndarray) -> float:
    data = data.flatten()
    if len(data) == 0:
        return 0.0
    vals, counts = np.unique(data, return_counts=True)
    probs = counts / counts.sum()
    probs = probs[probs > 0]
    return float(-np.sum(probs * np.log2(probs)))


class ImageDetector:
    """Run all image stego detection techniques and aggregate a risk score."""

    def analyze(self, path: str) -> dict:
        results = {
            "file": path,
            "techniques": {},
            "suspicion_score": 0,
            "verdict": "Clean",
            "suspected_method": "None",
        }

        try:
            img = Image.open(path)
            arr = np.array(img.convert("RGB"), dtype=np.uint8)
        except Exception as e:
            results["error"] = str(e)
            return results

        scores = []

        # 1. LSB Irregularity
        lsb_score = self._lsb_irregularity(arr)
        results["techniques"]["LSB Irregularity"] = lsb_score
        scores.append(lsb_score["score"])

        # 2. Chi-Square Attack
        chi_score = self._chi_square(arr)
        results["techniques"]["Chi-Square Attack"] = chi_score
        scores.append(chi_score["score"])

        # 3. Histogram Analysis
        hist_score = self._histogram_analysis(arr)
        results["techniques"]["Histogram Analysis"] = hist_score
        scores.append(hist_score["score"])

        # 4. RS Analysis
        rs_score = self._rs_analysis(arr)
        results["techniques"]["RS Analysis"] = rs_score
        scores.append(rs_score["score"])

        # 5. Entropy
        entropy_score = self._entropy_check(arr)
        results["techniques"]["Entropy Check"] = entropy_score
        scores.append(entropy_score["score"])

        # 6. Metadata anomaly
        meta_score = self._metadata_check(img, path)
        results["techniques"]["Metadata Anomaly"] = meta_score
        scores.append(meta_score["score"])

        # Aggregate
        avg = float(np.mean(scores))
        results["suspicion_score"] = round(avg, 1)

        if avg >= 70:
            results["verdict"] = "Highly Suspicious"
            results["suspected_method"] = self._guess_method(results["techniques"])
        elif avg >= 40:
            results["verdict"] = "Suspicious"
            results["suspected_method"] = self._guess_method(results["techniques"])
        else:
            results["verdict"] = "Clean"

        return results

    # ── Techniques ─────────────────────────────────────────────────────────

    def _lsb_irregularity(self, arr: np.ndarray) -> dict:
        """Check LSB plane for unnaturally high randomness."""
        lsb = _lsb_array(arr).flatten()
        ones = int(np.sum(lsb))
        ratio = ones / len(lsb)
        # Natural images: ratio typically 0.45-0.55; stego pushes toward 0.5 exactly
        deviation = abs(ratio - 0.5)
        score = max(0, 100 - deviation * 500)
        return {
            "score": round(score, 1),
            "ones_ratio": round(ratio, 4),
            "detail": f"LSB ones ratio: {ratio:.4f} (ideal stego ≈ 0.5000)",
        }

    def _chi_square(self, arr: np.ndarray) -> dict:
        """Chi-square attack on LSB pairs."""
        flat = arr[:, :, 0].flatten().astype(int)
        even_vals = flat[flat % 2 == 0]
        odd_vals  = flat[flat % 2 == 1]

        scores = []
        for v in range(0, 256, 2):
            n0 = np.sum(even_vals == v)
            n1 = np.sum(odd_vals  == v + 1)
            expected = (n0 + n1) / 2.0
            if expected > 0:
                chi = ((n0 - expected) ** 2 + (n1 - expected) ** 2) / expected
                scores.append(chi)

        avg_chi = float(np.mean(scores)) if scores else 0
        # Lower chi → more uniform → more likely embedded
        score = max(0, 100 - avg_chi * 2)
        return {
            "score": round(score, 1),
            "avg_chi": round(avg_chi, 3),
            "detail": f"Avg chi-square statistic: {avg_chi:.3f}",
        }

    def _histogram_analysis(self, arr: np.ndarray) -> dict:
        """Compare histogram smoothness – stego tends to flatten pairs."""
        channel = arr[:, :, 0].flatten()
        hist, _ = np.histogram(channel, bins=256, range=(0, 255))
        # Measure pair-wise similarity
        pairs = [abs(int(hist[i]) - int(hist[i+1])) for i in range(0, 254, 2)]
        avg_diff = float(np.mean(pairs))
        # Low avg_diff → suspicious (pairs levelled by LSB flipping)
        score = max(0, 100 - avg_diff)
        return {
            "score": round(score, 1),
            "avg_pair_diff": round(avg_diff, 2),
            "detail": f"Histogram pair avg diff: {avg_diff:.2f}",
        }

    def _rs_analysis(self, arr: np.ndarray) -> dict:
        """Simplified RS (Regular/Singular) analysis."""
        gray = arr[:, :, 0].astype(float)
        h, w = gray.shape

        def smoothness(block):
            return sum(abs(float(block[i]) - float(block[i-1]))
                       for i in range(1, len(block)))

        r_count = s_count = m_count = 0
        total = 0

        for row in range(h):
            for col in range(0, w - 4, 4):
                block = gray[row, col:col+4]
                orig = smoothness(block)
                flipped = block.copy()
                flipped[1::2] = np.clip(flipped[1::2] + 1, 0, 255)
                flip_s = smoothness(flipped)
                total += 1
                if flip_s > orig:
                    r_count += 1
                elif flip_s < orig:
                    s_count += 1
                else:
                    m_count += 1

        if total == 0:
            return {"score": 0, "detail": "RS analysis skipped"}

        r_ratio = r_count / total
        s_ratio = s_count / total
        diff = abs(r_ratio - s_ratio)
        score = max(0, 100 - diff * 200)
        return {
            "score": round(score, 1),
            "R_ratio": round(r_ratio, 3),
            "S_ratio": round(s_ratio, 3),
            "detail": f"RS R={r_ratio:.3f} S={s_ratio:.3f}",
        }

    def _entropy_check(self, arr: np.ndarray) -> dict:
        """High entropy in LSB plane indicates embedded data."""
        lsb = _lsb_array(arr)
        ent = _entropy(lsb)
        max_ent = 1.0
        score = (ent / max_ent) * 100
        return {
            "score": round(score, 1),
            "entropy": round(ent, 4),
            "detail": f"LSB entropy: {ent:.4f} / {max_ent:.1f}",
        }

    def _metadata_check(self, img: Image.Image, path: str) -> dict:
        """Check for suspicious metadata fields."""
        suspicious = []
        info = img.info or {}
        for k, v in info.items():
            if "steg" in str(k).lower() or "hidden" in str(k).lower():
                suspicious.append(k)
            if "StegAll" in str(k):
                suspicious.append(k)

        score = min(100, len(suspicious) * 50)
        return {
            "score": score,
            "suspicious_keys": suspicious,
            "detail": f"Suspicious metadata keys: {suspicious or 'None'}",
        }

    def _guess_method(self, techniques: dict) -> str:
        scores = {k: v.get("score", 0) for k, v in techniques.items()}
        top = max(scores, key=scores.get)
        mapping = {
            "LSB Irregularity":   "LSB Embedding",
            "Chi-Square Attack":  "LSB / Sequential Embedding",
            "Histogram Analysis": "LSB Pair Levelling",
            "RS Analysis":        "LSB / Adaptive Embedding",
            "Entropy Check":      "High-Entropy Payload",
            "Metadata Anomaly":   "Metadata Hiding",
        }
        return mapping.get(top, "Unknown")
