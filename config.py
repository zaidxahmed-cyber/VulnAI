"""
Central configuration for VulnAI.

All paths are resolved relative to the project root so the project works
on any machine regardless of where it is cloned or placed.

To override the NVD API key without editing source code, create a .env file
in the project root (see .env.example) or set the environment variable:
    NVD_API_KEY=your-key-here
"""

import os
from pathlib import Path

# ── Project root (the directory containing this file) ─────────────────────────
ROOT = Path(__file__).resolve().parent

# ── Model paths ───────────────────────────────────────────────────────────────
SEVERITY_MODEL_DIR   = ROOT / "models" / "severity"
REMEDIATION_MODEL_DIR = ROOT / "models" / "t5_remediation"

# ── Data paths ────────────────────────────────────────────────────────────────
NVD_FEED_DIR         = ROOT / "data" / "nvd_feeds"
DATASETS_DIR         = ROOT / "data" / "datasets"
OUTPUTS_DIR          = ROOT / "data" / "outputs"

# Commonly referenced dataset files
CVE_DATASET_CSV      = DATASETS_DIR / "CveDataset.csv"
REMEDIATION_DATASET_CSV = DATASETS_DIR / "RemediationDataset.csv"

# Runtime-generated intermediate / output files (written to outputs/)
CVE_DATA_CSV         = OUTPUTS_DIR / "CVEData.csv"
SEVERITY_CSV         = OUTPUTS_DIR / "SeverityPredictions.csv"
REMEDIATION_CSV      = OUTPUTS_DIR / "remediation.csv"
TEMP_INPUT_CSV       = OUTPUTS_DIR / "temp_input.csv"

# ── NVD API key ───────────────────────────────────────────────────────────────
# Loaded from environment variable; falls back to .env file via python-dotenv
# if installed.  Never hard-code a real key here.
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass  # python-dotenv is optional; set the env var manually if not installed

NVD_API_KEY = os.getenv("NVD_API_KEY", "")

# ── Gradio chatbot URL (used by the Streamlit sidebar link) ──────────────────
GRADIO_URL = os.getenv("GRADIO_URL", "http://127.0.0.1:7860")
