
# 🛡️ AI Phishing Detector

A machine learning-powered cybersecurity application that identifies potential phishing websites and suspicious emails using URL analysis, heuristic rules and risk assessment.

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-black?logo=flask)
![Machine Learning](https://img.shields.io/badge/Machine_Learning-Random_Forest-orange)
![Scikit Learn](https://img.shields.io/badge/Scikit_Learn-F7931E?logo=scikitlearn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-red)

## 📌 Project Overview

Phishing attacks attempt to deceive users into revealing sensitive information through fraudulent websites and emails.

AI Phishing Detector combines machine learning and rule-based analysis to identify suspicious patterns and provide an estimated security risk level.

## ✨ Key Features

- Machine learning-based URL classification
- Random Forest classification model
- Heuristic phishing detection
- Domain age verification using WHOIS
- Suspicious login form detection
- Email phishing analysis using NLP tokenization
- Risk scoring from 0 to 100
- High, medium and low risk classification
- Prediction confidence display
- SQLite-based scan history
- PDF report generation functionality
- Flask-based web interface
- Command-line phishing scanner

## 🛠️ Technology Stack

| Category | Technology |
|---|---|
| Programming Language | Python |
| Web Framework | Flask |
| Machine Learning | Scikit-learn |
| Classification Model | Random Forest |
| Data Processing | Pandas |
| Natural Language Processing | NLTK |
| HTML Parsing | BeautifulSoup |
| HTTP Requests | Requests |
| Domain Information | Python WHOIS |
| Database | SQLite |
| PDF Generation | ReportLab |
| Deployment Configuration | Gunicorn |

## 🧠 Machine Learning Model

The application uses a Random Forest classifier with 200 estimators.

The dataset is divided into:

- Training data: 80%
- Testing data: 20%

### URL Features

| Feature | Description |
|---|---|
| URL_Length | Total URL length |
| Has_At | Presence of @ symbol |
| Has_Hyphen | Presence of hyphen |
| Num_Dots | Number of dots |
| Has_HTTPS | HTTPS indicator |
| Num_Digits | Number of numerical characters |

The application combines model predictions with heuristic security checks.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User] --> B[Flask Web Application]
    B --> C[Website Scanner]
    B --> D[Email Analyzer]
    C --> E[Domain and Login Form Checks]
    E --> F[Heuristic Analysis]
    F --> G[Random Forest Classifier]
    G --> H[Risk Assessment]
    D --> I[NLP and Keyword Analysis]
    I --> J[Email Risk Classification]
    H --> K[Detection Results]
    K --> L[SQLite Scan History]
    K --> M[PDF Report Function]
```

## 📂 Project Structure

```text
AI-Phishing-Detector/
├── templates/
├── app.py
├── phishing_detector.py
├── phishing.csv
├── requirements.txt
├── scan_history.db
├── Procfile
└── README.md
```

## ⚙️ Installation

### Clone the Repository

```bash
git clone https://github.com/KathikReddy/AI-Phishing-Detector.git
cd AI-Phishing-Detector
```

### Create a Virtual Environment

```bash
python -m venv venv
```

Activate on Windows:

```bash
venv\Scripts\activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
pip install python-whois reportlab requests beautifulsoup4 nltk
```

### Download NLTK Resources

```bash
python -m nltk.downloader punkt punkt_tab
```

### Run the Web Application

```bash
python app.py
```

Open http://127.0.0.1:5000 in your browser.

### Run the Command-Line Scanner

```bash
python phishing_detector.py
```

## 🌐 Application Routes

| Route | Description |
|---|---|
| `/` | Website phishing scanner |
| `/email` | Email phishing analyzer |
| `/history` | Previous website scan results |

## 🔍 Risk Assessment

The application evaluates potential security risks using:

- Machine learning predictions
- Suspicious URL characteristics
- Domain registration age
- Credential input form detection
- Email content analysis

Results are presented as estimated risk indicators rather than guaranteed security verdicts.

## ⚠️ Known Limitations

- Model accuracy has not been independently benchmarked.
- Heuristic rules may produce false positives.
- WHOIS information may be unavailable for some domains.
- Legitimate login pages may be classified as suspicious.
- PDF generation exists as a backend function but does not currently have a dedicated download route.
- Additional security hardening is required before public production deployment.

## 🔒 Disclaimer

This application is an educational cybersecurity project. It should not be treated as a replacement for professional security software.

Use only authorized and controlled testing environments.

## 👨‍💻 Developer

**Challa Sri Venkata Karthik Reddy**

Computer Science and Engineering | Full Stack Developer

- [GitHub](https://github.com/KathikReddy)
- [LinkedIn](https://www.linkedin.com/in/karthik-reddy-challa-b32856350/)
- [Email](mailto:challakarthikreddy34@gmail.com)

---

⭐ If you find this project useful, consider starring the repository.
