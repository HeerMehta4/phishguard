"""Risk assessment engine: combines ML probability + rule-based findings."""
import os
import joblib
import pandas as pd

from .features import extract_features, explain_url, defang, normalize_url, FEATURE_NAMES

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "models", "url_model.joblib")
_bundle = None


def _model():
    global _bundle
    if _bundle is None and os.path.exists(MODEL_PATH):
        _bundle = joblib.load(MODEL_PATH)
    return _bundle


def level_for(score: int) -> str:
    return "High" if score >= 60 else "Medium" if score >= 30 else "Low"


def recommendations(level: str, kind: str) -> list[str]:
    base = {
        "High": ["Do not click links, open attachments or reply.",
                 "Do not enter passwords, OTPs or card details anywhere reached from this message.",
                 "Report it (e.g. forward to your IT/security team, or report phishing in your mail app) and delete it.",
                 "If you already interacted with it, change your password from a trusted device and contact your bank/provider."],
        "Medium": ["Treat as suspicious: do not click until verified.",
                   "Open the official website by typing its address yourself, or use the official app.",
                   "Contact the sender through a phone number or channel you already trust."],
        "Low": ["No strong red flags were found, but this is only an estimate.",
                "Still avoid entering credentials via links in unexpected messages.",
                "When in doubt, navigate to the service directly."],
    }[level]
    return base


def assess_url(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    f = extract_features(url)
    findings, rule_score = explain_url(url, f)

    ml_prob, ml_used = None, False
    b = _model()
    if b:
        X = pd.DataFrame([f])[b["features"]]
        ml_prob = float(b["model"].predict_proba(X)[0, 1])
        ml_used = True

    if ml_used:
        score = round(0.55 * ml_prob * 100 + 0.45 * rule_score)
        # Strong rule evidence should never be diluted by a model miss
        if rule_score >= 60:
            score = max(score, rule_score)
    else:
        score = rule_score
    score = max(0, min(100, int(score)))
    lvl = level_for(score)
    return {
        "type": "url", "input": raw_url, "defanged": defang(url), "score": score, "level": lvl,
        "ml_probability": None if ml_prob is None else round(ml_prob, 3),
        "rule_score": rule_score, "findings": findings,
        "recommendations": recommendations(lvl, "url"), "features": f,
    }
