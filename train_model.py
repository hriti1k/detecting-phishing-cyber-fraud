"""Train an experimental text classifier from evaluation_dataset.csv.
This tiny demo dataset is not suitable for real-world decisions.
"""
import csv
from pathlib import Path
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

base = Path(__file__).resolve().parent
with (base / "evaluation_dataset.csv").open(encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))
if len(rows) < 10 or len({r["label"] for r in rows}) < 2:
    raise SystemExit("Need at least 10 labeled examples across both classes.")
model = Pipeline([("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, sublinear_tf=True)),
                  ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42))])
model.fit([r["text"] for r in rows], [r["label"] for r in rows])
joblib.dump(model, base / "ml_model.joblib")
print(f"Saved experimental ML baseline to {base / 'ml_model.joblib'} using {len(rows)} hand-written examples.")
print("Do not interpret confidence as calibrated real-world probability; collect and validate a larger independent dataset first.")
