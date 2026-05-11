# 🛡 StegAll Pro – Advanced Steganography Suite

**Version:** 1.0  
**Platform:** Windows / Linux / macOS  
**Language:** Python 3.10+

---

## What is StegAll?

StegAll Pro is a professional-grade cybersecurity & digital forensics desktop application for:

- **Hiding** secret data inside images, audio, text files, or any file
- **Extracting** hidden payloads from suspicious files
- **Detecting** steganography using 10+ forensic algorithms
- **Generating** formal forensic reports (PDF, DOCX, HTML, TXT)

---

## Project Structure

```
StegAll/
├── main.py                    ← Entry point
├── requirements.txt
├── README.md
├── assets/                    ← Icons / images
├── ui/
│   ├── main_window.py         ← All 6 pages + sidebar
│   ├── dark_theme.py          ← QSS cybersecurity dark theme
│   └── widgets.py             ← DropZone, MetricCard, LogConsole, WorkerThread
├── modules/
│   ├── hide/
│   │   ├── image_hide.py      ← LSB, PVD, DCT, Metadata
│   │   ├── audio_hide.py      ← Audio LSB, Audio Metadata
│   │   ├── text_hide.py       ← Zero-width chars, Whitespace
│   │   └── eof_hide.py        ← EOF/Append method
│   ├── extract/
│   │   └── extractor.py       ← Universal auto-extractor
│   ├── detect/
│   │   ├── image_detect.py    ← LSB, Chi-square, RS, Entropy, Histogram
│   │   └── file_detect.py     ← Audio, Text, Generic file detection
│   ├── crypto/
│   │   └── aes.py             ← AES-256-CBC + PBKDF2, secure delete, hashes
│   └── reports/
│       └── report_gen.py      ← TXT, PDF, DOCX, HTML reports
├── logs/
└── temp/
```

---

## Installation

### Step 1 – Prerequisites

- Python 3.10 or newer  
- pip (comes with Python)

### Step 2 – Clone / download

```bash
git clone https://github.com/yourrepo/StegAll.git
cd StegAll
```

Or extract the ZIP and `cd` into the folder.

### Step 3 – Install dependencies

```bash
pip install -r requirements.txt
```

> On Linux you may need system libs:
> ```bash
> sudo apt install python3-dev libgl1-mesa-glx
> ```

### Step 4 – Run

```bash
python main.py
```

---

## Features at a Glance

### Hide Data
| Method             | Cover Type          |
|--------------------|---------------------|
| LSB                | PNG, BMP, TIFF      |
| PVD                | PNG, BMP            |
| DCT                | JPEG                |
| Metadata (PNG)     | PNG                 |
| Audio LSB          | WAV                 |
| Zero-Width Chars   | TXT                 |
| Whitespace Stego   | TXT                 |
| EOF Append         | Any file            |

All methods support **AES-256 encryption** before embedding.

### Detection Algorithms
- LSB Irregularity (ones-ratio analysis)
- Chi-Square Attack
- Histogram Pair Analysis
- RS (Regular/Singular) Analysis
- Entropy Check (LSB plane)
- Metadata Anomaly Detection
- Audio LSB Bit Distribution
- Noise Floor Analysis
- Zero-Width Character Detection
- Whitespace Pattern Analysis
- EOF Marker / Appended Data Detection
- File Signature (Magic Bytes) Validation
- Block Entropy Spike Detection

### Reports
Generated reports include:
- Analyst name & timestamp
- File name, path, size
- MD5 & SHA-256 hashes
- Verdict + suspicion score
- Technique-by-technique breakdown
- Extracted data preview
- Recommendations

---

## Build Standalone EXE (Windows)

```bash
pip install pyinstaller

pyinstaller --onefile --windowed --name StegAllPro main.py
```

The executable will be in `dist/StegAllPro.exe`.

To add a custom icon:
```bash
pyinstaller --onefile --windowed --icon=assets/icon.ico --name StegAllPro main.py
```

---

## Security Notes

- AES-256-CBC with PBKDF2 (200,000 iterations) key derivation
- Secure file deletion: files are overwritten with random bytes before deletion
- All operations run in background threads – UI never freezes
- Logs are written to `logs/` with timestamps

---

## License

MIT License – Free for academic and personal use.  
For commercial/forensic lab use, contact the author.

---

*StegAll Pro – Designed for MSc Cybersecurity Research & Digital Forensics*
