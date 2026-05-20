# VulnAI — AI-Powered CVE Prioritization & Remediation

An end-to-end vulnerability intelligence platform that ingests OpenVAS scan reports, enriches every CVE with CVSS metrics from the National Vulnerability Database (NVD), predicts severity with a trained Logistic Regression classifier, and generates human-readable remediation steps using a fine-tuned T5 transformer. Results are surfaced through an interactive Streamlit dashboard and an optional Gradio chatbot.

## Table of Contents

- [Project Overview](#project-overview)
- [Live Demo Features](#live-demo-features)
- [Tech Stack](#tech-stack)
- [Folder Structure](#folder-structure)
- [Pipeline Architecture](#pipeline-architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Example Output](#example-output)
- [CLI Tools](#cli-tools)
- [Author](#author)

## Project Overview

VulnAI demonstrates a production-quality machine learning pipeline for automated vulnerability remediation:

- Ingests OpenVAS scan reports (CSV format) and extracts CVE identifiers
- Enriches every CVE with CVSS metrics from the National Vulnerability Database (NVD)
- Maintains 24 local NVD JSON feeds (2002–2025, ~1 GB) with live NVD API v2 fallback
- Detects known public exploits using getsploit for critical impact assessment
- Predicts four-class severity (Critical / High / Medium / Low) via Logistic Regression trained on 384-dimensional Sentence-BERT embeddings
- Generates actionable remediation steps using a fine-tuned T5-base transformer model
- Renders an interactive Streamlit dashboard with severity breakdown, ranked CVE table, exploit alerts, and one-click CSV export
- Provides a Gradio chatbot interface for free-form CVE description → remediation queries
- Portable configuration with all paths relative to project root — no hard-coded user directories

## Live Demo Features

| Feature | Description |
|---------|-------------|
| **Automated CVE Enrichment** | Extracts CVE IDs from uploaded scan reports, matches against 24 local NVD feeds (2002–2025), falls back to live NVD API v2 for missing entries |
| **Exploit Detection** | Flags CVEs with known public exploits via getsploit integration for critical impact assessment |
| **Severity Prediction** | Four-class classification (Critical / High / Medium / Low) combining CVSS metrics, exploit availability, and Sentence-BERT embeddings |
| **AI-Generated Remediation** | Fine-tuned T5-base transformer produces concise, actionable remediation text per CVE |
| **Interactive Dashboard** | Streamlit UI with severity pie chart, sortable CVE table, exploit alerts, and one-click CSV export |
| **Chatbot Interface** | Standalone Gradio UI for free-form CVE description → remediation queries |
| **Portable Configuration** | All paths resolve relative to project root via config.py — works on any machine without modification |
| **Local-First Architecture** | 24 NVD JSON feeds (2002–2025) cached locally with live API fallback for complete offline functionality |

## Tech Stack

**Web UI**

- Streamlit (interactive dashboard)
- Gradio (chatbot interface)
- Plotly (severity visualizations)

**Machine Learning**

- Scikit-learn (Logistic Regression severity classifier)
- PyTorch (deep learning runtime)
- Transformers (T5-base fine-tuned remediation model)
- sentence-transformers (all-MiniLM-L6-v2, 384-dimensional embeddings)

**Data & Integration**

- Pandas, NumPy (data processing)
- NVD JSON feeds (local, 2002–2025)
- NVD API v2 (live fallback)
- getsploit (public exploit detection)

## Folder Structure

```
VulnAI/
├── src/                            # Application source code
│   ├── app.py                      # Streamlit web app — main entry point
│   ├── helper.py                   # Core pipeline (extract → embed → predict → remediate)
│   ├── chatbot.py                  # Gradio remediation chatbot (run separately)
│   ├── corpus_builder.py           # Fetches CVE data from NVD API to build T5 training corpus
│   └── cve_extractor.py            # Filters NVD feeds by keyword → exports dataset CSV
│
├── models/
│   ├── severity/                   # Logistic regression severity classifier
│   │   ├── logistic_model.pkl      # Trained model weights
│   │   ├── onehot_encoder.pkl      # OneHotEncoder for categorical CVSS features
│   │   ├── label_encoder.pkl       # LabelEncoder for Critical/High/Medium/Low
│   │   └── train_severity.py       # Script to retrain the classifier
│   │
│   └── t5_remediation/             # Fine-tuned T5-base remediation model
│       ├── model.safetensors       # Model weights (230 MB)
│       ├── config.json
│       ├── tokenizer.json
│       ├── tokenizer_config.json
│       ├── generation_config.json
│       ├── special_tokens_map.json
│       ├── spiece.model
│       └── checkpoint-4040/        # Final training checkpoint (for resuming)
│
├── data/
│   ├── datasets/                   # Source datasets
│   │   ├── CveDataset.csv          # ~92 MB — NVD records with CVSS features
│   │   └── RemediationDataset.csv  # ~9 MB — T5 fine-tuning training pairs
│   │
│   ├── nvd_feeds/                  # ~1 GB — NVD JSON feeds (2002–2025, 24 files)
│   │   └── nvdcve-1.1-<year>.json
│   │
│   └── outputs/                    # Auto-generated at runtime (git-ignored)
│       ├── CVEData.csv             # Intermediate: CVSS + embeddings
│       ├── SeverityPredictions.csv # Per-CVE severity predictions
│       ├── remediation.csv         # Per-CVE remediation suggestions
│       └── temp_input.csv          # Uploaded scan file (temporary)
│
├── docs/
│   ├── Report.pdf                  # Full project report
│   └── DemoVideo.mp4               # Demo walkthrough video
│
├── config.py                       # Central path & environment configuration
├── requirements.txt                # Python dependencies
├── .env.example                    # Template — copy to .env
├── .gitignore
└── README.md
```

## Pipeline Architecture

```
  OpenVAS Scan Report (CSV upload)
             │
             ▼
     Extract CVE IDs
             │
      ┌──────┴──────┐
      │             │
 Local NVD       NVD API v2
 JSON Feeds      (missing CVEs)
 2002–2025
      │             │
      └──────┬──────┘
             │  CVE descriptions + CVSS metrics
             ▼
     Clean descriptions
             │
             ▼
     Check public exploits
        (getsploit)
             │
             ▼
     Generate Sentence-BERT
        embeddings (384-dim)
             │
      ┌──────┴──────────────┐
      │                     │
  Severity             Remediation
  Prediction           Generation
  Logistic Reg.        T5 Transformer
  → Critical/High/     → Remediation
    Medium/Low           text per CVE
      │                     │
      └──────┬──────────────┘
             │
             ▼
     Streamlit Dashboard
     • Severity pie chart
     • Ranked CVE table
     • Exploit alerts
     • CSV export
```

## Prerequisites

- **Python 3.10 or higher** — https://python.org/downloads
- **getsploit** for public exploit detection (installed via pip)
- **(Recommended) CUDA-capable GPU** for T5 inference; CPU works but is significantly slower
- Approximately 2 GB free disk space for models, NVD feeds, and datasets

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/your-username/VulnAI.git
cd VulnAI
```

### 2. Create a Python virtual environment

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure your NVD API key (optional)

Copy the environment template:

```bash
# Windows
copy .env.example .env

# macOS / Linux
cp .env.example .env
```

Open `.env` and set your API key:

```
NVD_API_KEY=your-nvd-api-key-here
```

Get a free key at https://nvd.nist.gov/developers/request-an-api-key. The app still works without a key — it will only use the local NVD feeds and skip the API fallback.

## Usage

### Run the main Streamlit dashboard

```bash
streamlit run src/app.py
```

Open **http://localhost:8501** in your browser, then:

1. Upload an OpenVAS CSV scan report (must contain a `CVEs` column)
2. Click **Analyze CVEs**
3. View the **Severity Analysis** tab — pie chart + ranked severity table
4. View the **Remediation Suggestions** tab — per-CVE remediation text + exploit alerts
5. Download results using the CSV export buttons

### Run the Gradio remediation chatbot (optional)

Start this in a separate terminal:

```bash
python src/chatbot.py
```

Open **http://localhost:7860**, paste any CVE description, and get AI-generated remediation steps.

### Retrain the severity classifier

```bash
python models/severity/train_severity.py --dataset data/datasets/CveDataset.csv
```

### Build a new remediation corpus for T5 fine-tuning

```bash
python src/corpus_builder.py --start-year 2019 --end-year 2025 --max-cves 50000
```

### Extract a filtered CVE dataset from local NVD feeds

```bash
python src/cve_extractor.py --years 2022 2023 2024 2025 --output data/datasets/filtered_cves.csv
```

## Configuration

All paths and settings live in `config.py`. Every path is computed relative to the project root using `Path(__file__).resolve().parent`, so the project works on any machine regardless of where it is placed.

To change a setting, either edit `config.py` directly or set an environment variable in `.env`:

| Variable | Default | Description |
|----------|---------|-------------|
| `NVD_API_KEY` | (empty) | NVD API key for live CVE lookup fallback |
| `GRADIO_URL` | `http://127.0.0.1:7860` | URL shown in Streamlit sidebar chatbot link |

## Example Output

### Severity Predictions

| CVE_ID | Predicted_Severity |
|--------|-------------------|
| CVE-2021-44228 | 🔴 Critical |
| CVE-2023-44487 | 🔴 Critical |
| CVE-2022-26134 | 🟠 High |
| CVE-2023-23397 | 🟡 Medium |

### Remediation Suggestions

| CVE_ID | Remediation |
|--------|-------------|
| CVE-2021-44228 | Update Log4j to version 2.17.1 or later. Disable JNDI lookups via `log4j2.formatMsgNoLookups=true`. Restrict outbound LDAP traffic at the network level. |
| CVE-2023-44487 | Apply vendor patches. Implement HTTP/2 request rate limiting. Deploy a WAF with HTTP/2 rapid reset protection rules. |

## CLI Tools

### Build a new remediation corpus for T5 fine-tuning

```bash
python src/corpus_builder.py --start-year 2019 --end-year 2025 --max-cves 50000
```

### Extract a filtered CVE dataset from local NVD feeds

```bash
python src/cve_extractor.py --years 2022 2023 2024 2025 --output data/datasets/filtered_cves.csv
```

### Retrain the severity classifier

```bash
python models/severity/train_severity.py --dataset data/datasets/CveDataset.csv
```

## Dependencies

Full list in `requirements.txt`:

- **streamlit** — web UI
- **gradio** — chatbot interface
- **torch** — deep learning runtime
- **transformers** — T5 model + tokenizer
- **sentence-transformers** — Sentence-BERT embeddings
- **scikit-learn** — logistic regression classifier
- **pandas / numpy** — data processing
- **plotly** — visualisation
- **requests** — NVD API calls
- **beautifulsoup4** — HTML parsing (corpus builder)
- **tqdm** — progress bars
- **python-dotenv** — .env file loading
- **joblib** — model serialisation


## Author

**Zaid Ahmed**

Email: zaidahmed78654@gmail.com


---

**License:** This project was developed as an academic capstone. Contact the author before using it in production or redistributing.

