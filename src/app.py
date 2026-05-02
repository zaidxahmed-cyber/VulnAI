import sys
import asyncio
import os
from pathlib import Path

# Allow importing config and helper from the project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import pandas as pd
import plotly.express as px

from config import (
    SEVERITY_MODEL_DIR,
    REMEDIATION_MODEL_DIR,
    NVD_FEED_DIR,
    TEMP_INPUT_CSV,
    CVE_DATA_CSV,
    SEVERITY_CSV,
    REMEDIATION_CSV,
    GRADIO_URL,
)
from src.helper import run_pipeline

asyncio.set_event_loop(asyncio.new_event_loop())

st.set_page_config(page_title="VulnAI: CVE Prioritization & Remediation", layout="centered")

with st.sidebar.expander("💬 Chat Interface for Querying Remediation Info"):
    st.markdown("Use the chat interface to get remediation suggestions interactively.")
    if GRADIO_URL:
        st.markdown(
            f"[👉 Open CVE Remediation Chatbot]({GRADIO_URL}){{target='_blank'}}",
            unsafe_allow_html=True,
        )
    else:
        st.warning("Gradio chatbot is not running. Please start the chatbot script.")

st.title("🔐 AI-Powered CVE Prioritization and Remediation Tool")
st.markdown("Upload the OpenVAS Scan Report (csv format) and get prioritized severity & remediation.")

uploaded_file = st.file_uploader("Upload your CSV file", type=["csv"])


def plot_severity_pie(severity_df: pd.DataFrame) -> None:
    severity_count = severity_df["Predicted_Severity"].value_counts()
    fig = px.pie(
        severity_count,
        names=severity_count.index,
        values=severity_count.values,
        title="Severity Distribution (Pie Chart)",
    )
    st.plotly_chart(fig)


def add_severity_flag(severity: str) -> str:
    severity = severity.lower()
    flags = {"critical": "🔴 Critical", "high": "🟠 High", "medium": "🟡 Medium", "low": "🟢 Low"}
    return flags.get(severity, "⚪ Unknown")


def severity_sort_key(sev: str) -> int:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return order.get(str(sev).lower(), 4)


if st.button("🔍 Analyze CVEs"):
    if uploaded_file:
        TEMP_INPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
        with open(TEMP_INPUT_CSV, "wb") as f:
            f.write(uploaded_file.getbuffer())

        with st.spinner("Processing CVEs… This may take a few minutes."):
            run_pipeline(
                str(TEMP_INPUT_CSV),
                str(SEVERITY_MODEL_DIR),
                str(NVD_FEED_DIR),
                str(REMEDIATION_MODEL_DIR),
            )
            st.success("✅ Analysis complete!")

            severity_df = pd.read_csv(SEVERITY_CSV)
            severity_map = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            severity_df["Numerical_Severity"] = severity_df["Predicted_Severity"].apply(
                lambda x: severity_map.get(x.lower(), 4)
            )
            severity_df = severity_df.sort_values(by="Numerical_Severity")
            severity_df["Predicted_Severity"] = severity_df["Predicted_Severity"].apply(add_severity_flag)

            remediation_df = pd.read_csv(REMEDIATION_CSV)
            cve_data_df = pd.read_csv(CVE_DATA_CSV)

            merged_df = remediation_df.merge(
                cve_data_df[["CVE_ID", "exploit_available"]], on="CVE_ID", how="left"
            )
            merged_df["Exploit_Message"] = merged_df["exploit_available"].apply(
                lambda x: "⚠️ Public exploit available! Apply remediation immediately!" if x == 1 else ""
            )
            merged_df = merged_df.merge(
                severity_df[["CVE_ID", "Predicted_Severity", "Numerical_Severity"]],
                on="CVE_ID",
                how="left",
            )
            merged_df = merged_df.sort_values(by="Numerical_Severity")

            tab1, tab2 = st.tabs(["📊 Severity Analysis", "🛠️ Remediation Suggestions"])

            with tab1:
                st.subheader("📊 Predicted Severity")
                st.dataframe(severity_df[["CVE_ID", "Predicted_Severity"]])
                plot_severity_pie(severity_df)

            with tab2:
                st.subheader("🛠️ Remediation Suggestions")
                for _, row in merged_df.iterrows():
                    st.write(f"**CVE-ID**: {row['CVE_ID']}")
                    st.write(f"**Severity**: {row['Predicted_Severity']}")
                    st.write(f"**Remediation**: {row['remediation']}")
                    if row["Exploit_Message"]:
                        st.warning(row["Exploit_Message"])
                st.dataframe(
                    merged_df[["CVE_ID", "Predicted_Severity", "remediation", "Exploit_Message"]]
                )

            st.download_button(
                "⬇️ Download Severity CSV",
                data=severity_df.to_csv(index=False),
                file_name="SeverityPredictions.csv",
            )
            st.download_button(
                "⬇️ Download Remediation CSV",
                data=merged_df.to_csv(index=False),
                file_name="remediation.csv",
            )
    else:
        st.error("🚫 Please upload a valid CSV file containing CVE identifiers.")
