import os
import re
import csv
import json
import time
import sys
from pathlib import Path

import torch
import joblib
import requests
import subprocess
import pandas as pd
import numpy as np
from sentence_transformers import SentenceTransformer
from transformers import AutoTokenizer, AutoModelForSeq2SeqLM

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import NVD_API_KEY, CVE_DATA_CSV, SEVERITY_CSV, REMEDIATION_CSV


def print_banner() -> None:
    print("\n" + "=" * 80)
    print("  AI-Powered Vulnerability Prioritization and Remediation Tool")
    print("=" * 80 + "\n")


def extract_cves_from_csv(csv_file: str) -> list[str]:
    df = pd.read_csv(csv_file)
    df = df.dropna(subset=["CVEs"])
    cve_list = []
    for entry in df["CVEs"]:
        cves = re.findall(r"CVE-(\d{4})-\d+", entry)
        full_matches = re.findall(r"CVE-\d{4}-\d+", entry)
        for year_str, full_cve in zip(cves, full_matches):
            if 2002 <= int(year_str) <= 2025:
                cve_list.append(full_cve.strip())
    return sorted(set(cve_list))


def extract_features_from_nvd_feeds(cve_ids: list[str], nvd_feed_path: str) -> tuple:
    extracted_data, found_cves = [], set()
    for filename in os.listdir(nvd_feed_path):
        if not filename.startswith("nvdcve-1.1-") or not filename.endswith(".json"):
            continue
        with open(os.path.join(nvd_feed_path, filename), "r", encoding="utf-8") as f:
            data = json.load(f)
        for item in data.get("CVE_Items", []):
            cve_id = item["cve"]["CVE_data_meta"]["ID"]
            if cve_id not in cve_ids or cve_id in found_cves:
                continue
            desc_data = item["cve"]["description"]["description_data"]
            description = next((d["value"] for d in desc_data if d["lang"] == "en"), "")
            impact = item.get("impact", {})
            base_metric = impact.get("baseMetricV3") or impact.get("baseMetricV2") or {}
            cvss_data = base_metric.get("cvssV3", base_metric.get("cvssV2", {}))
            extracted_data.append({
                "CVE_ID": cve_id,
                "description": description,
                "CVSS_Score": cvss_data.get("baseScore"),
                "AttackVector": cvss_data.get("attackVector"),
                "AttackComplexity": cvss_data.get("attackComplexity"),
                "PrivilegesRequired": cvss_data.get("privilegesRequired"),
                "UserInteraction": cvss_data.get("userInteraction"),
                "Scope": cvss_data.get("scope"),
                "ConfidentialityImpact": cvss_data.get("confidentialityImpact"),
                "IntegrityImpact": cvss_data.get("integrityImpact"),
                "AvailabilityImpact": cvss_data.get("availabilityImpact"),
            })
            found_cves.add(cve_id)
    return extracted_data, found_cves


def query_nvd_api_for_missing(cve_ids: list[str], found_cves: set) -> list[dict]:
    if not NVD_API_KEY:
        print("⚠️  NVD_API_KEY not set — skipping API fallback for missing CVEs.")
        return []

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {"apiKey": NVD_API_KEY}
    results = []

    for cve_id in sorted(set(cve_ids) - found_cves):
        try:
            response = requests.get(url, headers=headers, params={"cveId": cve_id})
            response.raise_for_status()
            data = response.json()
            if not data.get("vulnerabilities"):
                continue
            vuln = data["vulnerabilities"][0]["cve"]
            description = next(
                (d["value"] for d in vuln.get("descriptions", []) if d["lang"] == "en"), ""
            )
            fields = {k: None for k in [
                "CVSS_Score", "AttackVector", "AttackComplexity", "PrivilegesRequired",
                "UserInteraction", "Scope", "ConfidentialityImpact", "IntegrityImpact",
                "AvailabilityImpact",
            ]}
            for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if version in vuln.get("metrics", {}):
                    cvss = vuln["metrics"][version][0]["cvssData"]
                    fields.update({
                        "CVSS_Score": cvss.get("baseScore"),
                        "AttackVector": cvss.get("attackVector"),
                        "AttackComplexity": cvss.get("attackComplexity"),
                        "PrivilegesRequired": cvss.get("privilegesRequired"),
                        "UserInteraction": cvss.get("userInteraction"),
                        "Scope": cvss.get("scope"),
                        "ConfidentialityImpact": cvss.get("confidentialityImpact"),
                        "IntegrityImpact": cvss.get("integrityImpact"),
                        "AvailabilityImpact": cvss.get("availabilityImpact"),
                    })
                    break
            results.append({"CVE_ID": cve_id, "description": description, **fields})
            time.sleep(1)
        except Exception as e:
            print(f"⚠️  Error fetching {cve_id}: {e}")
    return results


def clean_description(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r"[^a-zA-Z0-9\s]", "", text)
    return " ".join(text.split())


def generate_embeddings(df: pd.DataFrame) -> pd.DataFrame:
    model = SentenceTransformer("all-MiniLM-L6-v2")
    embeddings = model.encode(df["description_clean"].tolist(), show_progress_bar=True)
    embedding_df = pd.DataFrame(
        embeddings, columns=[f"embedding_{i}" for i in range(embeddings.shape[1])]
    )
    return pd.concat([df.reset_index(drop=True), embedding_df], axis=1)


def check_exploit(cve_id: str) -> tuple[int, str]:
    result = subprocess.run(["getsploit", cve_id], capture_output=True, text=True)
    output = result.stdout
    if "Total found exploits" in output:
        match = re.search(r"Total found exploits: (\d+)", output)
        if match and int(match.group(1)) > 0:
            urls = re.findall(r"https?://[^\s]+", output)
            if len(urls) > 1:
                return 1, urls[1]
    return 0, ""


def predict_severity(input_csv: str, model_dir: str) -> pd.DataFrame:
    df = pd.read_csv(input_csv)
    model = joblib.load(os.path.join(model_dir, "logistic_model.pkl"))
    encoder = joblib.load(os.path.join(model_dir, "onehot_encoder.pkl"))
    label_encoder = joblib.load(os.path.join(model_dir, "label_encoder.pkl"))

    categorical_cols = [
        "AttackVector", "AttackComplexity", "PrivilegesRequired",
        "UserInteraction", "Scope", "ConfidentialityImpact",
        "IntegrityImpact", "AvailabilityImpact",
    ]
    numerical_cols = ["exploit_available", "CVSS_Score"] + [
        col for col in df.columns if col.startswith("embedding_")
    ]

    encoded_cat = encoder.transform(df[categorical_cols])
    encoded_cat_df = pd.DataFrame(
        encoded_cat, columns=encoder.get_feature_names_out(categorical_cols)
    )
    X_new = pd.concat(
        [df[numerical_cols].reset_index(drop=True), encoded_cat_df.reset_index(drop=True)], axis=1
    )
    if hasattr(model, "feature_names_in_"):
        X_new = X_new[list(model.feature_names_in_)]

    predicted_labels = label_encoder.inverse_transform(model.predict(X_new))
    results_df = pd.DataFrame({"CVE_ID": df["CVE_ID"], "Predicted_Severity": predicted_labels})
    SEVERITY_CSV.parent.mkdir(parents=True, exist_ok=True)
    results_df.to_csv(SEVERITY_CSV, index=False)
    return results_df


def generate_remediations(model_dir: str, csv_path: str = None) -> pd.DataFrame:
    if csv_path is None:
        csv_path = str(CVE_DATA_CSV)

    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSeq2SeqLM.from_pretrained(model_dir)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)

    df = pd.read_csv(csv_path)
    inputs = ["summarize: " + desc for desc in df["description_clean"].fillna("")]
    encodings = tokenizer(
        inputs, padding=True, truncation=True, max_length=512, return_tensors="pt"
    )
    with torch.no_grad():
        generated_ids = model.generate(
            input_ids=encodings["input_ids"].to(device),
            attention_mask=encodings["attention_mask"].to(device),
            max_length=128,
        )
    preds = tokenizer.batch_decode(generated_ids, skip_special_tokens=True)
    output_df = pd.DataFrame({
        "CVE_ID": df["CVE_ID"],
        "description_clean": df["description_clean"],
        "remediation": preds,
    })
    REMEDIATION_CSV.parent.mkdir(parents=True, exist_ok=True)
    output_df.to_csv(REMEDIATION_CSV, index=False)
    return output_df


def run_pipeline(
    input_csv: str,
    severity_model_dir: str,
    nvd_feed_path: str,
    remediation_model_dir: str,
) -> bool:
    print_banner()

    cves = extract_cves_from_csv(input_csv)
    print(f"Extracted {len(cves)} unique CVEs.")

    features, found_cves = extract_features_from_nvd_feeds(cves, nvd_feed_path)
    print(f"Found {len(found_cves)} CVEs in local NVD feeds.")

    missing_data = query_nvd_api_for_missing(cves, found_cves)
    print(f"Queried {len(missing_data)} missing CVEs from NVD API.")

    df = pd.DataFrame(
        features + missing_data,
        columns=[
            "CVE_ID", "description", "CVSS_Score", "AttackVector", "AttackComplexity",
            "PrivilegesRequired", "UserInteraction", "Scope",
            "ConfidentialityImpact", "IntegrityImpact", "AvailabilityImpact",
        ],
    )
    df = df[df["AttackVector"].notna() & (df["AttackVector"].str.strip() != "")]
    print(f"After filtering, {len(df)} rows remain with valid AttackVector.")

    df["description_clean"] = df["description"].fillna("").apply(clean_description)
    df["exploit_available"] = df["CVE_ID"].apply(lambda cve: check_exploit(cve)[0])

    df_embed = generate_embeddings(df)
    CVE_DATA_CSV.parent.mkdir(parents=True, exist_ok=True)
    df_embed.to_csv(CVE_DATA_CSV, index=False)

    severity_results = predict_severity(str(CVE_DATA_CSV), severity_model_dir)
    print(severity_results.head())

    remediations = generate_remediations(remediation_model_dir)
    print(remediations.head())

    return True
