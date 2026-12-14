"""Small educational evaluation on evaluation_dataset.csv; results are not proof of real-world accuracy."""
import csv
from pathlib import Path
from main import assess

path = Path(__file__).with_name("evaluation_dataset.csv")
rows = list(csv.DictReader(path.open(encoding="utf-8")))
counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
for row in rows:
    pred = "phishing" if assess("SMS", row["text"])["risk_score"] >= 50 else "legitimate"
    actual = row["label"]
    if actual == "phishing" and pred == "phishing": counts["TP"] += 1
    elif actual == "legitimate" and pred == "legitimate": counts["TN"] += 1
    elif actual == "legitimate" and pred == "phishing": counts["FP"] += 1
    else: counts["FN"] += 1
total = len(rows)
accuracy = (counts["TP"] + counts["TN"]) / total if total else 0
precision = counts["TP"] / (counts["TP"] + counts["FP"]) if counts["TP"] + counts["FP"] else 0
recall = counts["TP"] / (counts["TP"] + counts["FN"]) if counts["TP"] + counts["FN"] else 0
print(f"Samples: {total}")
print("Confusion counts:", counts)
print(f"Accuracy: {accuracy:.1%}; Precision: {precision:.1%}; Recall: {recall:.1%}")
print("WARNING: tiny hand-written demo dataset; these metrics are not representative of real-world performance.")
