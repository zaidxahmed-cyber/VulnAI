"""
Standalone script to filter NVD JSON feeds by network/OS keywords and export
a CSV dataset suitable for model training.

Usage:
    python src/cve_extractor.py
    python src/cve_extractor.py --years 2022 2023 2024 2025 --output data/datasets/filtered_cves.csv
"""

import argparse
import csv
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import NVD_FEED_DIR, DATASETS_DIR

NETWORK_KEYWORDS = [
    "open port", "SSL", "TLS", "weak encryption", "firewall", "misconfiguration",
    "network service", "remote code execution", "denial of service", "DDoS",
    "protocol vulnerability", "man-in-the-middle", "DoS", "spoofing", "port scanning",
    "unsecured", "insecure communication",
]

OS_KEYWORDS = [
    "outdated", "unpatched", "SSH", "FTP", "SMB", "Linux", "Windows", "service",
    "privilege escalation", "buffer overflow", "kernel vulnerability",
    "remote code execution", "denial of service", "exploitable",
    "local privilege escalation", "unsecure", "root access", "zero-day",
    "authentication bypass", "administrator", "local access", "windows vulnerability",
]

FIELDNAMES = [
    "CVE_ID", "Description", "CWE_ID", "CVSS_Score", "Severity", "AttackVector",
    "AttackComplexity", "PrivilegesRequired", "UserInteraction", "Scope",
    "ConfidentialityImpact", "IntegrityImpact", "AvailabilityImpact",
]


def matches_keywords(description: str, keywords: list[str]) -> bool:
    pattern = "|".join(re.escape(k) for k in keywords)
    return bool(re.search(pattern, description, re.IGNORECASE))


def extract_cves(years: list[int], output_path: Path) -> int:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(output_path, mode="w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file, fieldnames=FIELDNAMES, quotechar='"', quoting=csv.QUOTE_ALL
        )
        writer.writeheader()

        for year in years:
            feed_file = NVD_FEED_DIR / f"nvdcve-1.1-{year}.json"
            if not feed_file.exists():
                print(f"⚠️  Feed file not found: {feed_file}")
                continue

            print(f"Processing {feed_file.name} …")
            with open(feed_file, "r", encoding="utf-8") as f:
                cve_data = json.load(f)

            for item in cve_data.get("CVE_Items", []):
                cve = item.get("cve", {})
                cve_id = cve.get("CVE_data_meta", {}).get("ID", "")
                desc_list = cve.get("description", {}).get("description_data", [])
                cwe_id = ""
                if cve.get("problemtype", {}).get("problemtype_data"):
                    cwe_items = cve["problemtype"]["problemtype_data"][0].get("description", [])
                    if cwe_items:
                        cwe_id = cwe_items[0].get("value", "")

                for desc in desc_list:
                    description = desc.get("value", "").strip()
                    if not description:
                        continue
                    if not (
                        matches_keywords(description, NETWORK_KEYWORDS)
                        or matches_keywords(description, OS_KEYWORDS)
                    ):
                        continue

                    impact = item.get("impact", {}).get("baseMetricV3", {}).get("cvssV3", {})
                    cvss_score = impact.get("baseScore", "")
                    if not cvss_score:
                        continue

                    writer.writerow({
                        "CVE_ID": cve_id,
                        "Description": description.replace("\n", " ").replace("\r", " ").strip(),
                        "CWE_ID": cwe_id,
                        "CVSS_Score": cvss_score,
                        "Severity": impact.get("baseSeverity", ""),
                        "AttackVector": impact.get("attackVector", ""),
                        "AttackComplexity": impact.get("attackComplexity", ""),
                        "PrivilegesRequired": impact.get("privilegesRequired", ""),
                        "UserInteraction": impact.get("userInteraction", ""),
                        "Scope": impact.get("scope", ""),
                        "ConfidentialityImpact": impact.get("confidentialityImpact", ""),
                        "IntegrityImpact": impact.get("integrityImpact", ""),
                        "AvailabilityImpact": impact.get("availabilityImpact", ""),
                    })
                    count += 1

    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract filtered CVEs from NVD JSON feeds.")
    parser.add_argument(
        "--years", nargs="+", type=int, default=[2022, 2023, 2024, 2025],
        help="NVD feed years to process (default: 2022 2023 2024 2025)",
    )
    parser.add_argument(
        "--output", type=Path,
        default=DATASETS_DIR / "filtered_extracted_cves.csv",
        help="Output CSV path",
    )
    args = parser.parse_args()

    total = extract_cves(args.years, args.output)
    print(f"Done. {total} CVEs written to {args.output}")
