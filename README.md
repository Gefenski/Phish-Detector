# Phish Detector

ML-powered phishing email and URL detector with Gemini AI enhancement. Real-time classification and threat scoring.

![Python](https://img.shields.io/badge/Python-3.10+-3776ab?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3+-f7931e?logo=scikitlearn&logoColor=white)
![Gemini](https://img.shields.io/badge/Gemini_AI-enhanced-4285f4?logo=google&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0+-000000?logo=flask&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ed?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-45%20passed-22c55e)

---

## Features

- **URL Analysis** — Extracts 25 features from URLs including domain entropy, suspicious TLDs, brand impersonation, IP-based hosting, and URL shortener detection
- **Email Analysis** — Extracts 25 features from email content including urgency/threat language, credential requests, impersonation, manipulation, sender-link mismatches, and HTML analysis
- **Gemini AI Enhancement** — When a Gemini API key is configured, augments ML results with deep contextual analysis: social engineering tactic identification, reasoning, and actionable recommendations (blended 60% ML / 40% AI scoring)
- **Threat Scoring** — 0-100 threat score with risk levels (safe / low / medium / high / critical)
- **Explainability** — Returns human-readable signals explaining why content was flagged
- **Interactive Dashboard** — Dark-themed glassmorphism UI with animated threat gauge, scan history, session statistics, radar scanning animation, and feature breakdown charts
- **REST API** — JSON endpoints for integration into existing pipelines
- **CLI** — Command-line tool for quick scans and batch processing
- **Docker** — One-command deployment with Docker Compose

## Project Structure

```
Phish Detector/
├── phish_detector/
│   ├── __init__.py
│   ├── detector.py              # Main PhishDetector API
│   ├── data_generator.py        # Synthetic training data
│   ├── features/
│   │   ├── url_features.py      # URL feature extraction (25 features)
│   │   └── email_features.py    # Email feature extraction (20 features)
│   └── models/
│       └── classifier.py        # Scikit-learn classifier + threat scoring
│   └── ai_analyzer.py          # Gemini AI integration
├── templates/
│   └── index.html               # Dashboard HTML
├── static/
│   ├── css/style.css            # Glassmorphism dark theme
│   └── js/app.js                # Interactive frontend
├── models/                      # Trained model files (.joblib)
├── tests/                       # Pytest test suite (40 tests)
├── app.py                       # Flask web API + dashboard
├── cli.py                       # Command-line interface
├── train.py                     # Model training script
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

## Quick Start

### Docker (recommended)

```bash
# Without Gemini (ML-only)
docker compose up --build

# With Gemini AI enhancement
GEMINI_API_KEY=your_key_here docker compose up --build

# Open http://localhost:5000
```

### Manual Install

```bash
pip install -r requirements.txt
python train.py

# Optional: enable Gemini AI
export GEMINI_API_KEY=your_key_here    # Linux/Mac
set GEMINI_API_KEY=your_key_here       # Windows
```

### Scan a URL (CLI)

```bash
python cli.py url "http://paypal-secure.login.tk/verify?user=admin"
```

### Scan an Email (CLI)

```bash
python cli.py email \
  --subject "URGENT: Account Suspended" \
  --sender "security@not-a-real-bank.com" \
  --body "Your account has been suspended. Verify your password immediately at https://evil-bank.tk/login or face legal action within 24 hours!"
```

### Batch Scan

```bash
# urls.txt — one URL per line
python cli.py batch urls.txt --json
```

### Web Dashboard

```bash
python app.py
# Open http://localhost:5000
```

## REST API

### Scan URL

```bash
curl -X POST http://localhost:5000/api/scan/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://suspicious-site.tk/login"}'
```

### Scan Email

```bash
curl -X POST http://localhost:5000/api/scan/email \
  -H "Content-Type: application/json" \
  -d '{"body": "Click here to verify your account", "sender": "admin@fake.com", "subject": "Urgent"}'
```

### Response Format

```json
{
  "input_type": "url",
  "is_phishing": true,
  "threat_score": 82.3,
  "risk_level": "critical",
  "details": {
    "url": "http://suspicious-site.tk/login",
    "top_signals": [
      "Domain uses a suspicious top-level domain",
      "Connection is not encrypted (no HTTPS)"
    ],
    "features": { "..." : "..." }
  }
}
```

## Python API

```python
from phish_detector import PhishDetector

detector = PhishDetector()

result = detector.scan_url("http://paypal.evil.tk/signin")
print(result.threat_score)   # 87.4
print(result.risk_level)     # "critical"
print(result.is_phishing)    # True

result = detector.scan_email(
    body="Verify your password immediately!",
    sender="security@fake-bank.com",
    subject="Account Suspended"
)
print(result.threat_score)   # 73.2
```

## How It Works

1. **Feature Extraction** — URLs and emails are transformed into fixed-length numeric feature vectors capturing structural, linguistic, and behavioral indicators of phishing
2. **ML Classification** — A calibrated Random Forest classifier (scikit-learn) predicts phishing probability from the feature vectors
3. **AI Enhancement** — When online, Gemini analyses the content contextually — identifying social engineering tactics, deception strategies, and nuanced red flags that pattern-matching misses
4. **Score Blending** — ML and AI scores are combined (60/40 weight) to produce a final threat score
5. **Signal Detection** — Rule-based analysis plus AI-generated insights provide fully explainable results

## Testing

```bash
python -m pytest tests/ -v
```

## Tech Stack

- **Python 3.10+**
- **scikit-learn** — Random Forest classifier with calibrated probabilities
- **Flask** — Web API and interactive dashboard
- **Gemini AI** — Deep contextual analysis via Google's Gemini 2.5 Flash
- **Docker** — Containerised deployment with Gunicorn
- **pandas / NumPy** — Data processing
- **tldextract** — Domain parsing
- **BeautifulSoup4** — HTML email parsing
