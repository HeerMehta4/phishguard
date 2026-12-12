"""Train the URL phishing classifier.

Usage:  python train.py [--data data/urls.csv]
CSV needs columns: url,label  (label: 1 = phishing, 0 = legitimate)
"""
import argparse, json
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split, cross_val_score

from phishguard.features import extract_features, FEATURE_NAMES

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="data/urls.csv")
args = ap.parse_args()

df = pd.read_csv(args.data).dropna(subset=["url", "label"]).drop_duplicates("url")
print(f"Loaded {len(df)} rows | phishing={int(df.label.sum())} legit={int((df.label == 0).sum())}")

X = pd.DataFrame([extract_features(u) for u in df["url"]])[FEATURE_NAMES]
y = df["label"].astype(int)

# Hold out a TEST set the model never sees during training
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

model = RandomForestClassifier(n_estimators=300, max_depth=18, min_samples_leaf=2,
                               class_weight="balanced", random_state=42, n_jobs=-1)
cv = cross_val_score(model, X_tr, y_tr, cv=5, scoring="f1")
print(f"5-fold CV F1 (train split): {cv.mean():.3f} +/- {cv.std():.3f}")

model.fit(X_tr, y_tr)
pred = model.predict(X_te)
proba = model.predict_proba(X_te)[:, 1]
p, r, f1, _ = precision_recall_fscore_support(y_te, pred, average="binary")
print("\n=== Held-out test set ===")
print(classification_report(y_te, pred, target_names=["legitimate", "phishing"], digits=3))
cm = confusion_matrix(y_te, pred)
print("Confusion matrix [[TN FP],[FN TP]]:\n", cm)

imp = sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda t: -t[1])
print("\nTop features:")
for n, v in imp[:10]:
    print(f"  {n:24s} {v:.3f}")

joblib.dump({"model": model, "features": FEATURE_NAMES}, "models/url_model.joblib")
json.dump({"precision": p, "recall": r, "f1": f1, "roc_auc": roc_auc_score(y_te, proba),
           "cv_f1_mean": cv.mean(), "n_train": len(X_tr), "n_test": len(X_te),
           "confusion_matrix": cm.tolist(), "top_features": imp[:10], "data_file": args.data},
          open("models/metrics.json", "w"), indent=2)
print("\nSaved models/url_model.joblib and models/metrics.json")
