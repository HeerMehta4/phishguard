<div align="center">

# 🛡️ PhishGuard

**Intelligent phishing detection for suspicious links and emails, with a risk score and a plain-English explanation of *why*.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Random%20Forest-F7931E?logo=scikitlearn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-history-003B57?logo=sqlite&logoColor=white)

</div>

---

> ⚠️ **PhishGuard gives a risk *estimate*, not a guarantee.** A low score does not prove a message is safe, and a high score does not prove it is malicious. It analyses links **as text only** and **never opens, visits or downloads them.**
---

## ✨ Features

| Feature | What it does |
|---|---|
| **Email analyzer** | Detects urgency, credential requests, threats, fake rewards and generic greetings. Checks headers for Reply-To mismatches, spoofed display names and failed SPF/DKIM/DMARC |
| **URL scanner** | Flags IP-based hosts, the `@` trick, punycode look-alikes, brand impersonation, suspicious TLDs, URL shorteners, excessive subdomains and more |
| **ML detection** | Random Forest trained on 24 engineered URL features |
| **Risk scoring** | Combines ML probability with transparent rules into a 0–100 score (Low / Medium / High) |
| **Explainable results** | Every finding is listed with a severity and a reason in plain language |
| **Link-text mismatch** | Catches emails that show `paypal.com` but actually point somewhere else |
| **History dashboard** | Every analysis is stored in SQLite and can be reopened |
| **PDF reports** | Export any analysis as a shareable PDF |
| **Safe by design** | URLs are displayed defanged (`hxxp://evil[.]com`), and no network request is ever made to a submitted link |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    UI["Web UI<br/>(upload email / paste URL)"] --> API["Flask backend"]
    API --> EA["Email analyzer<br/>wording · headers · links"]
    API --> UA["URL analyzer<br/>24 features + rules"]
    UA --> ML["Random Forest<br/>phishing probability"]
    EA --> UA
    ML --> RE["Risk assessment engine<br/>ML + rules → 0-100"]
    UA --> RE
    EA --> RE
    RE --> DB[("SQLite<br/>history")]
    RE --> DASH["Dashboard<br/>score · findings · advice"]
    DB --> PDF["PDF report"]
```

**Scoring**

- **URL:** `0.55 × ML probability + 0.45 × rule score`. Strong rule evidence (≥ 60) is never diluted by the model.
- **Email:** `wording/header/link rules + 0.6 × highest-risk link score`.
- **Levels:** Low `< 30` · Medium `30–59` · High `≥ 60`.

---

## 🚀 Quick start

```bash
git clone https://github.com/HeerMehta4/phishguard.git
cd phishguard

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python make_sample_dataset.py      # optional: synthetic starter data (skip if you have a real dataset)
python train.py                    # trains the model and prints precision / recall / F1
python app.py                      # open http://127.0.0.1:5000
```
---

## 🔌 API

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/analyze/url` | Body: `{"url": "..."}` |
| `POST` | `/api/analyze/email` | Body: `{"text": "..."}` |
| `GET` | `/api/history` | Last 50 analyses |
| `GET` | `/api/analysis/<id>` | Full stored result |
| `GET` | `/report/<id>.pdf` | PDF report |
| `DELETE` | `/api/history` | Clear history |

```bash
curl -X POST http://127.0.0.1:5000/api/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypal-secure-login-verify.xyz/confirm"}'
```

---

## 📁 Project structure

```
phishguard/
├── app.py                     # Flask app and routes
├── train.py                   # model training and evaluation
├── make_sample_dataset.py     # synthetic starter dataset generator
├── requirements.txt
├── phishguard/
│   ├── features.py            # URL feature extraction + explainable rules
│   ├── email_analyzer.py      # wording, header and link checks
│   ├── risk.py                # combines ML probability and rules into a score
│   ├── db.py                  # SQLite history
│   └── report.py              # PDF export (ReportLab)
├── templates/index.html       # dashboard
├── static/                    # CSS and JavaScript
├── data/                      # training data (urls.csv)
├── models/                    # trained model + metrics
└── tests/                     # unit tests
```

Run the tests with:

```bash
pip install pytest
python -m pytest tests
```

---

## ⚠️ Limitations

- **No live lookups.** There are no WHOIS, domain-age, DNS, certificate, reputation or page-content checks. This is deliberate, since they would require contacting the target.
- **Brand-new phishing sites** on normal-looking URLs, **compromised legitimate sites** and well-written **spear-phishing** can score Low.
- **False positives are possible**: real services use words like `login`/`verify`, and genuine senders use link shorteners.
- **Email analysis is rule-based** (English phrases), not machine-learned.
- **Model quality depends entirely on the training data.** Synthetic data overstates real-world performance.

Always verify unexpected messages through an official channel you already trust, such as typing the website address yourself or calling the number on your card.

---

## 🧰 Tech stack

**Python** · **Flask** · **scikit-learn** · **Pandas / NumPy** · **SQLite** · **ReportLab** · HTML / CSS / JavaScript

---

## 👤 Author

**Heer Mehta** · [GitHub](https://github.com/HeerMehta4)

## 📄 License

Released under the MIT License. Add a `LICENSE` file to the repo (GitHub: *Add file → Create new file → name it `LICENSE` → Choose a license template*).

---

<div align="center">
<sub>Built for learning and awareness. Not a substitute for professional email security tools.</sub>
</div>
