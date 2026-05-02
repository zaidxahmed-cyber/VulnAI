"""
Train the logistic regression severity classifier.

Usage:
    python models/severity/train_severity.py
    python models/severity/train_severity.py --dataset data/datasets/CveDataset.csv
"""

import argparse
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, classification_report, f1_score,
    precision_score, recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, OneHotEncoder

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from config import CVE_DATASET_CSV, SEVERITY_MODEL_DIR

CATEGORICAL_COLS = [
    "AttackVector", "AttackComplexity", "PrivilegesRequired",
    "UserInteraction", "Scope", "ConfidentialityImpact",
    "IntegrityImpact", "AvailabilityImpact",
]


def prepare_data(filepath: Path, use_embeddings: bool = True, test_size: float = 0.2):
    print("Loading dataset…")
    df = pd.read_csv(filepath)
    cve_ids = df["CVE_ID"].reset_index(drop=True)

    numerical_cols = ["exploit_available", "CVSS_Score"]
    if use_embeddings:
        numerical_cols += [col for col in df.columns if col.startswith("embedding_")]

    encoder = OneHotEncoder(sparse_output=False)
    encoded_cat = encoder.fit_transform(df[CATEGORICAL_COLS])
    encoded_cat_df = pd.DataFrame(
        encoded_cat, columns=encoder.get_feature_names_out(CATEGORICAL_COLS)
    )
    X = pd.concat(
        [df[numerical_cols].reset_index(drop=True), encoded_cat_df.reset_index(drop=True)], axis=1
    )

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(df["Severity"])

    print("Splitting data…")
    X_train, X_test, y_train, y_test, cve_train, cve_test = train_test_split(
        X, y, cve_ids, test_size=test_size, random_state=42
    )
    return X_train, X_test, y_train, y_test, cve_train, cve_test, encoder, label_encoder


def train_and_save(X_train, y_train, encoder, label_encoder, output_dir: Path):
    print("Training logistic regression model…")
    model = LogisticRegression(max_iter=1000, multi_class="multinomial")
    model.fit(X_train, y_train)

    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_dir / "logistic_model.pkl")
    joblib.dump(encoder, output_dir / "onehot_encoder.pkl")
    joblib.dump(label_encoder, output_dir / "label_encoder.pkl")
    print(f"Model and encoders saved to {output_dir}")
    return model


def evaluate(model, X_test, y_test, cve_test, label_encoder, output_dir: Path):
    y_pred = model.predict(X_test)
    true_labels = label_encoder.inverse_transform(y_test)
    pred_labels = label_encoder.inverse_transform(y_pred)

    pd.DataFrame({
        "cve_id": cve_test.values,
        "true_label": true_labels,
        "predicted_label": pred_labels,
    }).to_csv(output_dir / "cve_predictions_with_ids.csv", index=False)

    print("\n=== Evaluation Metrics ===")
    print(f"Accuracy:  {accuracy_score(y_test, y_pred):.4f}")
    print(f"Precision: {precision_score(y_test, y_pred, average='weighted'):.4f}")
    print(f"Recall:    {recall_score(y_test, y_pred, average='weighted'):.4f}")
    print(f"F1-score:  {f1_score(y_test, y_pred, average='weighted'):.4f}")
    print("\nClassification Report:")
    print(classification_report(true_labels, pred_labels))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the CVE severity logistic regression model.")
    parser.add_argument("--dataset", type=Path, default=CVE_DATASET_CSV)
    parser.add_argument("--output-dir", type=Path, default=SEVERITY_MODEL_DIR)
    parser.add_argument("--no-embeddings", action="store_true")
    args = parser.parse_args()

    X_train, X_test, y_train, y_test, cve_train, cve_test, encoder, label_encoder = prepare_data(
        args.dataset, use_embeddings=not args.no_embeddings
    )
    model = train_and_save(X_train, y_train, encoder, label_encoder, args.output_dir)
    evaluate(model, X_test, y_test, cve_test, label_encoder, args.output_dir)
