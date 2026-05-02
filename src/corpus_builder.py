"""
Remediation Corpus Builder.

Fetches CVE data from the NVD API, enriches descriptions with generic
remediation patterns, and exports a JSON + CSV corpus for T5 fine-tuning.

Usage:
    python src/corpus_builder.py
    python src/corpus_builder.py --start-year 2019 --end-year 2025 --max-cves 500000
"""

import argparse
import json
import re
import sys
import time
from pathlib import Path

import pandas as pd
import requests
from bs4 import BeautifulSoup
from tqdm import tqdm

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import DATASETS_DIR, NVD_API_KEY

REMEDIATION_PATTERNS = {
    "sql injection": (
        "1. Use prepared statements with parameterized queries.\n"
        "2. Adopt an ORM framework.\n"
        "3. Validate and sanitize all user inputs.\n"
        "4. Apply the principle of least privilege to database accounts."
    ),
    "cross-site scripting|xss": (
        "1. Encode all output with context-appropriate escaping.\n"
        "2. Implement Content Security Policy (CSP) headers.\n"
        "3. Use frameworks that auto-escape output.\n"
        "4. Validate and sanitize all user inputs."
    ),
    "buffer overflow": (
        "1. Update to the latest patched version of the affected software.\n"
        "2. Use memory-safe programming languages where possible.\n"
        "3. Enable ASLR and DEP/NX protections.\n"
        "4. Apply available vendor security patches."
    ),
    "authentication bypass": (
        "1. Implement multi-factor authentication.\n"
        "2. Use properly implemented session management.\n"
        "3. Apply security patches to authentication mechanisms.\n"
        "4. Audit authentication logic for flaws."
    ),
    "directory traversal": (
        "1. Sanitize and validate all file paths.\n"
        "2. Restrict file access with whitelists.\n"
        "3. Implement proper access controls.\n"
        "4. Avoid passing user input directly to file-system APIs."
    ),
    "remote code execution|rce": (
        "1. Keep all software updated.\n"
        "2. Apply security patches promptly.\n"
        "3. Implement strict input validation.\n"
        "4. Follow the principle of least privilege."
    ),
    "denial of service|dos": (
        "1. Implement rate limiting and request throttling.\n"
        "2. Deploy a Web Application Firewall (WAF).\n"
        "3. Optimize resource usage and set connection timeouts.\n"
        "4. Use a CDN with DDoS mitigation capabilities."
    ),
    "information disclosure": (
        "1. Improve error handling to prevent leaking sensitive data.\n"
        "2. Enforce proper access controls.\n"
        "3. Use HTTPS for all communications.\n"
        "4. Audit logging systems to ensure no sensitive data is logged."
    ),
    "privilege escalation": (
        "1. Apply the principle of least privilege to all accounts.\n"
        "2. Keep OS and software up-to-date.\n"
        "3. Implement role-based access controls.\n"
        "4. Regularly audit user permissions and system configs."
    ),
    "command injection": (
        "1. Validate and sanitize all user inputs.\n"
        "2. Use safer APIs that avoid shell invocations.\n"
        "3. Escape special characters appropriately.\n"
        "4. Apply least-privilege to processes executing commands."
    ),
}


class RemediationCorpusBuilder:
    def __init__(self, output_file: str = "remediation_corpus.json"):
        self.output_file = Path(output_file)
        self.corpus: list[dict] = []

    def fetch_nvd_data(self, start_year: int = 2020, end_year: int = 2024, max_cves: int = 1000) -> None:
        print(f"Fetching CVE data from {start_year} to {end_year}…")
        total_cves = 0

        for year in range(start_year, end_year + 1):
            if total_cves >= max_cves:
                break
            url = (
                f"https://services.nvd.nist.gov/rest/json/cves/2.0/"
                f"?pubStartDate={year}-01-01T00:00:00.000-05:00"
                f"&pubEndDate={year}-04-14T23:59:59.999-05:00&resultsPerPage=2000"
            )
            try:
                response = requests.get(url, timeout=30)
                response.raise_for_status()
                data = response.json()

                for item in data.get("vulnerabilities", []):
                    if total_cves >= max_cves:
                        break
                    cve = item.get("cve", {})
                    cve_id = cve.get("id")
                    descriptions = cve.get("descriptions", [])
                    description = next((d["value"] for d in descriptions if d["lang"] == "en"), None)
                    if not description:
                        continue

                    cvss_v3 = cve.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData", {})
                    ref_urls = [ref["url"] for ref in cve.get("references", []) if ref.get("url")]

                    self.corpus.append({
                        "cve_id": cve_id,
                        "vulnerability_description": description,
                        "cvss_score": cvss_v3.get("baseScore", 0),
                        "reference_urls": ref_urls,
                        "remediation_steps": self._extract_remediation_from_description(description),
                    })
                    total_cves += 1

                time.sleep(0.6)
            except Exception as e:
                print(f"Error fetching CVEs for {year}: {e}")
                time.sleep(2)

        print(f"Fetched {total_cves} CVEs.")

    def _extract_remediation_from_description(self, description: str) -> str:
        indicators = [
            "update to version", "upgrade to", "patch", "fix", "mitigate",
            "workaround", "solution", "remediate", "resolved in",
        ]
        sentences = re.split(r"(?<!\w\.\w.)(?<![A-Z][a-z]\.)(?<=\.|\?)\s", description)
        remediation_sentences = [
            s for s in sentences if any(ind in s.lower() for ind in indicators)
        ]
        return " ".join(remediation_sentences) if remediation_sentences else (
            "No specific remediation steps found in the description."
        )

    def generate_generic_remediation_steps(self) -> None:
        print("Applying generic remediation patterns…")
        for item in self.corpus:
            description = item["vulnerability_description"].lower()
            for pattern, remediation in REMEDIATION_PATTERNS.items():
                if re.search(pattern, description):
                    if item["remediation_steps"] == "No specific remediation steps found in the description.":
                        item["remediation_steps"] = remediation
                    else:
                        item["remediation_steps"] += f"\n\nGeneral remediation:\n{remediation}"
                    break

    def save_corpus(self) -> None:
        self.output_file.parent.mkdir(parents=True, exist_ok=True)
        print(f"Saving {len(self.corpus)} entries to {self.output_file}…")
        with open(self.output_file, "w", encoding="utf-8") as f:
            json.dump(self.corpus, f, indent=2)

        csv_path = self.output_file.with_suffix(".csv")
        pd.DataFrame(self.corpus).to_csv(csv_path, index=False)
        print(f"Corpus saved as JSON and CSV ({csv_path}).")

    def build_corpus(self, start_year: int = 2020, end_year: int = 2024, max_cves: int = 1000) -> int:
        self.fetch_nvd_data(start_year, end_year, max_cves)
        self.generate_generic_remediation_steps()
        self.save_corpus()
        return len(self.corpus)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build a CVE remediation corpus from the NVD API.")
    parser.add_argument("--start-year", type=int, default=2019)
    parser.add_argument("--end-year", type=int, default=2025)
    parser.add_argument("--max-cves", type=int, default=500000)
    parser.add_argument(
        "--output", type=str,
        default=str(DATASETS_DIR / "vulnerability_remediation_corpus.json"),
    )
    args = parser.parse_args()

    builder = RemediationCorpusBuilder(args.output)
    total = builder.build_corpus(args.start_year, args.end_year, args.max_cves)
    print(f"Corpus built with {total} entries.")
