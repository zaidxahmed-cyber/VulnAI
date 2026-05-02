"""
Gradio-based CVE Remediation Chatbot.

Run this script independently before (or alongside) the Streamlit app:
    python src/chatbot.py

The chatbot will be accessible at http://127.0.0.1:7860
"""

import sys
import threading
from pathlib import Path

import torch
import gradio as gr
from transformers import T5Tokenizer, T5ForConditionalGeneration

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import REMEDIATION_MODEL_DIR

model_dir = str(REMEDIATION_MODEL_DIR)
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

tokenizer = T5Tokenizer.from_pretrained(model_dir)
model = T5ForConditionalGeneration.from_pretrained(model_dir).to(device)


def get_remediation(cve_description: str) -> str:
    input_text = "summarize: " + cve_description
    encodings = tokenizer(
        input_text,
        padding=True,
        truncation=True,
        max_length=512,
        return_tensors="pt",
    ).to(device)
    with torch.no_grad():
        generated_ids = model.generate(
            input_ids=encodings["input_ids"],
            attention_mask=encodings["attention_mask"],
            max_length=128,
        )
    return tokenizer.decode(generated_ids[0], skip_special_tokens=True)


iface = gr.Interface(
    fn=get_remediation,
    inputs="text",
    outputs="text",
    title="CVE Remediation Chatbot",
    description="Enter a CVE description to get AI-generated remediation steps.",
)


def launch_gradio() -> None:
    iface.launch(share=False, inbrowser=False)


if __name__ == "__main__":
    threading.Thread(target=launch_gradio).start()
