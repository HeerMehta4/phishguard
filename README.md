# PhishGuard – Intelligent Phishing Detection System

Flask web app that analyses suspicious **URLs** and **emails**, produces a 0–100 risk score, explains *why*,
stores a history in SQLite and exports a PDF report.

> **Safety:** PhishGuard performs static, text-only analysis. It never opens, fetches, resolves or downloads a link.
> Results are a *risk estimate*, not a guarantee.

## Run it
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python make_sample_dataset.py    # synthetic starter data -> data/urls.csv  (skip if you have a real dataset)
python train.py                  # trains Random Forest, prints precision/recall/F1, saves models/
python app.py                    # open http://127.0.0.1:5000
```

## Architecture
```
Browser (HTML/CSS/JS)
   │  POST /api/analyze/url | /api/analyze/email
Flask (app.py)
   ├─ phishguard/features.py        URL features + explainable rules
   ├─ phishguard/email_analyzer.py  wording, headers (Reply-To, SPF/DKIM), link-text mismatch
   ├─ phishguard/risk.py            ML probability (Random Forest) + rule score → 0-100
   ├─ phishguard/db.py              SQLite history
   └─ phishguard/report.py          PDF export (ReportLab)
```
Scoring: `URL score = 0.55 × ML probability + 0.45 × rule score` (strong rule evidence is never diluted).
`Email score = wording/header/link rules + 0.6 × worst link score`.  Levels: Low <30, Medium 30–59, High ≥60.

## Use a REAL dataset (important for your report)
The bundled generator creates **synthetic** URLs, so its ~99% F1 is optimistic. For credible numbers, build `data/urls.csv`
(columns `url,label`, 1 = phishing, 0 = legitimate) from:
- **PhishTank / OpenPhish** feeds (phishing URLs) – read them as text, never visit them
- **Tranco top-sites list** or **Kaggle "Phishing Site URLs"** / **UCI Phishing Websites** (legitimate URLs)

Then `python train.py --data data/urls.csv`. Keep the test split untouched, and report precision, recall, F1 and the confusion matrix.
Check for duplicates and for the same domain appearing in both train and test (leakage).

## Known limitations (put these in your documentation)
- No live reputation, WHOIS/domain-age, DNS, certificate or page-content checks (deliberately avoided: they require contacting the target).
- New phishing domains on normal-looking URLs, compromised legitimate sites and well-written spear-phishing can score Low.
- Legitimate services can trigger rules (e.g. real "account/login" URLs, shorteners used by genuine senders).
- Email analysis is rule-based (English phrases), not ML. A text classifier (TF-IDF + Logistic Regression) trained on a real corpus such as
  the Enron + Nazario phishing corpora would be a good extension.
- Metrics depend entirely on the dataset; synthetic data overstates real-world performance.

## Ideas to extend
TF-IDF email classifier · URLhaus/PhishTank blocklist lookup (offline copy) · confidence calibration · user feedback ("was this right?") ·
Docker · unit tests · browser extension · Streamlit version of the dashboard.
