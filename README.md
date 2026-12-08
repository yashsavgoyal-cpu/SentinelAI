# SentinelAI
### AI-Assisted Phishing, Scam and Threat Detection System

SentinelAI is a cybersecurity project designed to identify potential phishing attempts, fraudulent messages, suspicious URLs, and social engineering attacks.

The project combines rule-based security analysis with locally hosted Artificial Intelligence to evaluate suspicious content and generate risk assessments.

It aims to explore how traditional cybersecurity techniques and AI-assisted analysis can work together to improve digital communication security.

**Project Status:** Active Development

---

## 1. Key Features

### Email Security Analysis
- Analyses email content for suspicious patterns and social engineering indicators.
- Identifies urgency, threats, credential requests, and financial lures.
- Examines sender identity and domain-related indicators.
- Performs URL analysis to identify suspicious links and potential impersonation.
- Generates risk assessments based on detected indicators.

### SMS Scam Detection
- Android-based SMS integration using Kotlin.
- Automatic capture of incoming SMS messages.
- Message analysis for potential scam and phishing indicators.
- Python-based backend analysis integration.
- Risk assessment of suspicious messages.

### URL Threat Detection
- Detects potential typosquatting and domain impersonation.
- Identifies suspicious subdomains.
- Examines Unicode character manipulation.
- Detects IP-based URLs.
- Evaluates suspicious URL characteristics.

### AI-Assisted Message Analysis
- Integrates locally hosted AI through Ollama.
- Uses the Qwen 3.5 (4B) model for additional message analysis.
- Combines AI-assisted analysis with rule-based detection.
- Provides additional context for security assessments.

### Risk Assessment
- Combines security findings into a risk score.
- Classifies potential threats by severity.
- Provides detailed analysis reports.

---

## 2. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core detection engine and analysis |
| Kotlin | Android application development |
| Streamlit | Web-based user interface |
| Ollama | Local AI model execution |
| Qwen 3.5 (4B) | AI-assisted message analysis |
| Regular Expressions | Pattern-based threat detection |
| tldextract | Domain and subdomain analysis |
| REST API | Application and backend communication |
| Git and GitHub | Version control and project management |

---

## 3. Project Structure

```text
SentinelAI/
│
├── app.py
├── main.py
├── risk_engine.py
├── ai_analyzer.py
├── url_analyzer.py
│
├── gmail_security/
│   ├── __init__.py
│   ├── email_analyzer.py
│   ├── email_extractor.py
│   ├── email_auth_analyzer.py
│   ├── gmail_auth.py
│   └── sender_identity_analyzer.py
│
├── SentinelAI_SMS_only_files/
│   ├── sms_security/
│   │   ├── __init__.py
│   │   └── sms_analyzer.py
│   └── tests/
│       └── test_sms_security.py
│
├── SentinelAI_Phase_7_Call_only_files/
│   ├── call_security/
│   │   ├── __init__.py
│   │   └── call_analyzer.py
│   └── tests/
│       └── test_call_security.py
│
├── tests/
│   └── test_security_engine.py
│
├── requirements.txt
├── .gitignore
├── README.md
└── RELEASE_NOTES.md
```

Android Kotlin source files are maintained as part of the Android application component.

**Note:** The Gmail authentication files `credentials.json` and `token.json` are intentionally excluded from version control.

---

## 4. How SentinelAI Works

SentinelAI follows a layered approach to threat analysis.

1. The user provides an email or suspicious message, or an integrated application receives an SMS.
2. The content is passed to the relevant analysis component.
3. The rule-based detection engine examines suspicious patterns and indicators.
4. URL analysis evaluates embedded links and domain characteristics.
5. The local AI model provides additional message analysis.
6. The findings are combined into a risk assessment.
7. The system generates a security report with the identified indicators and risk classification.

---

## 5. Local AI Integration

SentinelAI uses Ollama to execute an AI model locally rather than depending on an external cloud-based AI service for its AI analysis.

**Model:** Qwen 3.5 (4B)

This integration explores the use of locally hosted Large Language Models in cybersecurity applications.

The AI component supplements the rule-based detection engine rather than replacing deterministic security checks.

---

## 6. Installation and Setup

### Prerequisites

- Python
- Git
- Ollama
- Qwen 3.5 (4B) model
- Android Studio for Android development

### Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/SentinelAI.git

cd SentinelAI
```

### Create a Virtual Environment

```bash
python3 -m venv .venv

source .venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Set Up Ollama

Install Ollama and download the required model:

```bash
ollama pull qwen3.5:4b
```

Start Ollama and verify that the model is available locally.

### Launch the Web Interface

```bash
streamlit run app.py
```

The application should be accessible at:

```text
http://localhost:8501
```

---

## 7. Security and Privacy

SentinelAI is being developed with an emphasis on local analysis and responsible handling of sensitive information.

- Local AI inference through Ollama.
- Sensitive authentication files are excluded from the public repository.
- No real credentials or personal message data should be committed.
- Security assessments should be treated as indicators, not guarantees.

Gmail integration requires separately configured OAuth credentials. Users must provide their own authorized credentials.

---

## 8. Current Development Status

SentinelAI is an actively evolving project.

Current development focuses on:
- Improving email threat analysis.
- Strengthening URL detection mechanisms.
- Refining rule-based risk assessment.
- Improving AI-assisted message analysis.
- Developing Android SMS integration.
- Testing detection accuracy and reducing false positives.

### Future Development

Planned improvements include:

- Enhanced phishing and scam detection.
- Improved real-time SMS protection.
- More comprehensive email security.
- Call scam detection and suspicious caller protection.
- Further Android integration.
- Improved detection accuracy and explainability.

---

## 9. Project Motivation

The motivation behind SentinelAI is to explore practical applications of cybersecurity and Artificial Intelligence in addressing everyday digital threats.

Through this project, I am exploring phishing detection, social engineering analysis, URL security, Android development, locally hosted AI models, and multi-layered threat assessment.

SentinelAI is both a learning initiative and an ongoing attempt to develop a practical cybersecurity solution.

---

## 10. Disclaimer

SentinelAI is an educational and developmental cybersecurity project.

It is not a guarantee against phishing, fraud, malware, or other cyber threats. Detection results may contain false positives or false negatives.

Users should independently verify suspicious communications and links before interacting with them.

---

**Developed as an ongoing cybersecurity project.**

