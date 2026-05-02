# VulnAI — AI-Powered CVE Prioritization & Remediation

VulnAI is an end-to-end vulnerability intelligence platform that ingests **OpenVAS scan reports**, enriches every CVE with CVSS metrics from the National Vulnerability Database (NVD), predicts severity with a trained **Logistic Regression** classifier, and generates human-readable remediation steps using a fine-tuned **T5 transformer**. Results are surfaced through an interactive **Streamlit** dashboard and an optional **Gradio** chatbot.

---

## Features

- **Automated CVE enrichment** — extracts CVE IDs from uploaded scan reports and matches them against 24 local NVD JSON feeds (2002–2025), falling back to the live NVD API v2 for anything not found locally
- **Exploit detection** — flags CVEs that have known public exploits using `getsploit`
- **Severity prediction** — four-class classification (Critical / High / Medium / Low) combining CVSS metrics, exploit availability, and 384-dimensional Sentence-BERT embeddings
- **AI-generated remediation** — fine-tuned T5-base transformer produces concise, actionable remediation text per CVE
- **Interactive dashboard** — Streamlit UI with severity pie chart, sortable tables, exploit alerts, and one-click CSV export
- **Chatbot interface** — standalone Gradio UI for free-form CVE description → remediation queries
- **Portable configuration** — all paths resolve relative to the project root via `config.py`; no hard-coded user directories anywhere

---

## Tech Stack

| Layer | Technology |
|---|---|
| Web UI | Streamlit |
| Chatbot UI | Gradio |
| Severity classifier | Scikit-learn — Logistic Regression |
| Text embeddings | sentence-transformers (`all-MiniLM-L6-v2`) |
| Remediation model | Hugging Face Transformers — T5-base (fine-tuned) |
| Deep learning runtime | PyTorch |
| Data processing | Pandas, NumPy |
| Visualisation | Plotly |
| CVE data | NVD JSON feeds (local) + NVD API v2 (live fallback) |

---

## Project Structure

```
VA&RE_Project/
│
├── src/                            # All application source code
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
│   │   ├── label_encoder.pkl       # LabelEncoder for Critical/High/Medium/Low classes
│   │   └── train_severity.py       # Script to retrain the classifier
│   │
│   └── t5_remediation/             # Fine-tuned T5-base remediation model
│       ├── model.safetensors       # Model weights (230 MB) — used for inference
│       ├── config.json
│       ├── tokenizer.json
│       ├── tokenizer_config.json
│       ├── generation_config.json
│       ├── special_tokens_map.json
│       ├── spiece.model
│       └── checkpoint-4040/        # Final training checkpoint (for resuming training)
│           ├── model.safetensors
│           ├── optimizer.pt
│           ├── trainer_state.json
│           └── ...
│
├── data/
│   ├── datasets/                   # Source datasets
│   │   ├── CveDataset.csv          # ~92 MB — NVD CVE records with CVSS features
│   │   └── RemediationDataset.csv  # ~9 MB  — T5 fine-tuning training pairs
│   │
│   ├── nvd_feeds/                  # ~1 GB — NVD JSON feeds (2002–2025, 24 files)
│   │   └── nvdcve-1.1-<year>.json
│   │
│   └── outputs/                    # Auto-generated at runtime (git-ignored)
│       ├── CVEData.csv             # Intermediate: CVSS features + embeddings
│       ├── SeverityPredictions.csv # Per-CVE severity predictions
│       ├── remediation.csv         # Per-CVE remediation suggestions
│       └── temp_input.csv          # Uploaded scan file (temporary)
│
├── docs/
│   ├── Report.pdf                  # Full project report
│   └── DemoVideo.mp4               # Demo walkthrough video
│
├── config.py                       # Central path & environment variable configuration
├── requirements.txt                # Python dependency list
├── .env.example                    # Template — copy to .env and add your API key
├── .gitignore
└── README.md
```

---

## Installation

### Prerequisites

- Python 3.10 or higher
- `getsploit` for public exploit detection: `pip install getsploit`
- A CUDA-capable GPU is recommended for T5 inference; CPU works but is significantly slower

### 1. Clone and set up the environment

```bash
git clone https://github.com/your-username/VulnAI.git
cd VulnAI

python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure your NVD API key

```bash
# Windows
copy .env.example .env

# macOS / Linux
cp .env.example .env
```

Open `.env` and set your key:

```
NVD_API_KEY=your-nvd-api-key-here
```

Get a free key at [https://nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key).
The app still works without a key — it will only use the local NVD feeds and skip the API fallback.

---

## Usage

### Run the main Streamlit app

```bash
streamlit run src/app.py
```

Open [http://localhost:8501](http://localhost:8501) in your browser, then:

1. Upload an **OpenVAS CSV scan report** (must contain a `CVEs` column)
2. Click **Analyze CVEs**
3. View the **Severity Analysis** tab — pie chart + ranked severity table
4. View the **Remediation Suggestions** tab — per-CVE remediation text + exploit alerts
5. Download results using the CSV export buttons

### Run the remediation chatbot (optional)

Start this in a separate terminal before or alongside the Streamlit app:

```bash
python src/chatbot.py
```

Open [http://localhost:7860](http://localhost:7860), paste any CVE description, and get AI-generated remediation steps.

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

---

## Configuration

All paths and settings live in [`config.py`](config.py). Every path is computed relative to the project root using `Path(__file__).resolve().parent`, so the project works on any machine regardless of where it is placed.

To change a setting, either edit `config.py` directly or set an environment variable in `.env`:

| Variable | Default | Description |
|---|---|---|
| `NVD_API_KEY` | *(empty)* | NVD API key for live CVE lookup fallback |
| `GRADIO_URL` | `http://127.0.0.1:7860` | URL shown in the Streamlit sidebar chatbot link |

---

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

---

## Example Output

**Severity Predictions**

| CVE_ID | Predicted_Severity |
|---|---|
| CVE-2021-44228 | 🔴 Critical |
| CVE-2023-44487 | 🔴 Critical |
| CVE-2022-26134 | 🟠 High |
| CVE-2023-23397 | 🟡 Medium |

**Remediation Suggestions**

| CVE_ID | Remediation |
|---|---|
| CVE-2021-44228 | Update Log4j to version 2.17.1 or later. Disable JNDI lookups via `log4j2.formatMsgNoLookups=true`. Restrict outbound LDAP traffic at the network level. |
| CVE-2023-44487 | Apply vendor patches. Implement HTTP/2 request rate limiting. Deploy a WAF with HTTP/2 rapid reset protection rules. |

---

## Dependencies

Full list in [`requirements.txt`](requirements.txt):

```
streamlit          — web UI
gradio             — chatbot interface
torch              — deep learning runtime
transformers       — T5 model + tokenizer
sentence-transformers — Sentence-BERT embeddings
scikit-learn       — logistic regression classifier
pandas / numpy     — data processing
plotly             — visualisation
requests           — NVD API calls
beautifulsoup4     — HTML parsing (corpus builder)
tqdm               — progress bars
python-dotenv      — .env file loading
joblib             — model serialisation
```

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m "Add my feature"`
4. Push and open a Pull Request

Please follow PEP 8, add type hints to new functions, and never commit `.env` files or large binary/data files.

---

## License

This project was developed as an academic capstone. Contact the author before using it in production or redistributing.

---

## Author

**Zaid Ahmed**
