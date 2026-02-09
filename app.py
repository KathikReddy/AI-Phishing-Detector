from flask import Flask, render_template, request, send_file
import pandas as pd
import re
import whois
from datetime import datetime
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import sqlite3
import io
import requests
from bs4 import BeautifulSoup
import nltk
from nltk.tokenize import word_tokenize

app = Flask(__name__)

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect("scan_history.db")
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT,
        result TEXT,
        confidence TEXT,
        risk_score TEXT,
        risk_level TEXT,
        scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ---------------- TRAIN ML MODEL ----------------
data = pd.read_csv("phishing.csv")
X = data[['URL_Length','Has_At','Has_Hyphen','Num_Dots','Has_HTTPS','Num_Digits']]
y = data['Result']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
model = RandomForestClassifier(n_estimators=200)
model.fit(X_train, y_train)

last_scan = {}

# ---------------- FEATURE EXTRACTION ----------------
def extract_features(url):
    features = []
    features.append(len(url))
    features.append(1 if "@" in url else 0)
    features.append(1 if "-" in url else 0)
    features.append(url.count("."))
    features.append(1 if url.startswith("https") else 0)
    features.append(sum(c.isdigit() for c in url))
    return [features]

# ---------------- HEURISTIC RULES ----------------
def rule_based_check(url):
    suspicious_words = [
        "login","verify","update","bank","secure","account",
        "paypal","otp","signin","confirm","password"
    ]

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        return True

    if len(url) > 70:
        return True

    for word in suspicious_words:
        if word in url.lower():
            return True

    return False

# ---------------- DOMAIN AGE ----------------
def get_domain_age(url):
    try:
        domain = url.split("//")[-1].split("/")[0]
        w = whois.whois(domain)

        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        age_days = (datetime.now() - creation_date).days
        return age_days
    except:
        return None

# ---------------- LOGIN PAGE DETECTOR ----------------
def detect_login_form(url):
    try:
        if not url.startswith("http"):
            url = "http://" + url

        response = requests.get(url, timeout=5, headers={'User-Agent':'Mozilla/5.0'})
        soup = BeautifulSoup(response.text, "html.parser")

        password_fields = soup.find_all("input", {"type":"password"})
        return len(password_fields) > 0
    except:
        return False

# ---------------- RISK SCORE ----------------
def calculate_risk(url, age, ml_probability):
    score = 0

    if age is not None and age < 30:
        score += 40

    suspicious_words = ["login","verify","update","bank","secure","account","paypal","otp"]
    for word in suspicious_words:
        if word in url.lower():
            score += 10

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 25

    if not url.startswith("https"):
        score += 10

    if ml_probability is not None:
        score += int(ml_probability * 15)

    return min(score, 100)

# ---------------- PDF REPORT ----------------
def generate_pdf(url, result, confidence, risk_score, risk_level):
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)

    pdf.setFont("Helvetica", 12)
    pdf.drawString(200, 750, "PHISHING WEBSITE SCAN REPORT")
    pdf.drawString(50, 700, f"Scanned URL: {url}")
    pdf.drawString(50, 670, f"Detection Result: {result}")
    pdf.drawString(50, 640, f"Confidence: {confidence}")
    pdf.drawString(50, 610, f"Risk Score: {risk_score}/100")
    pdf.drawString(50, 580, f"Risk Level: {risk_level}")

    pdf.drawString(50, 540, "Recommendation:")
    if "HIGH" in str(risk_level):
        pdf.drawString(70, 510, "Do NOT visit this website. Possible credential theft.")
    elif "MEDIUM" in str(risk_level):
        pdf.drawString(70, 510, "Proceed with caution.")
    else:
        pdf.drawString(70, 510, "Website appears safe.")

    pdf.save()
    buffer.seek(0)
    return buffer

# ---------------- EMAIL ANALYZER ----------------
def analyze_email(text):

    phishing_words = [
        "urgent","verify","account","password","bank","login",
        "confirm","click","link","update","suspended","otp",
        "limited","immediately","winner","prize","free","reward"
    ]

    words = word_tokenize(text.lower())
    score = 0

    for word in words:
        if word in phishing_words:
            score += 1

    if "http://" in text or "https://" in text:
        score += 3

    sensitive = ["password","otp","cvv","pin"]
    for s in sensitive:
        if s in text.lower():
            score += 3

    if score >= 6:
        return "⚠ Phishing Email Detected", "HIGH RISK 🔴"
    elif score >= 3:
        return "Suspicious Email", "MEDIUM RISK 🟠"
    else:
        return "Safe Email", "LOW RISK 🟢"

# ---------------- MAIN ROUTE ----------------
@app.route("/", methods=["GET","POST"])
def home():
    global last_scan

    result = ""
    confidence = ""
    risk_score = ""
    risk_level = ""
    url = ""

    if request.method == "POST":
        url = request.form["url"]

        age = get_domain_age(url)
        has_login = detect_login_form(url)

        if age is not None and age < 30:
            result = "⚠ HIGH RISK: Newly Registered Domain"
            confidence = f"Domain Age: {age} days"
            risk_score = 90
            risk_level = "HIGH RISK 🔴"

        elif has_login:
            result = "⚠ Suspicious Login Page Detected"
            confidence = "Page requests credentials"
            risk_score = 85
            risk_level = "HIGH RISK 🔴"

        elif rule_based_check(url):
            result = "⚠ Phishing Website Detected (Heuristic Analysis)"
            confidence = "Suspicious URL Pattern"
            risk_score = 75
            risk_level = "HIGH RISK 🔴"

        else:
            feature_names = ['URL_Length','Has_At','Has_Hyphen','Num_Dots','Has_HTTPS','Num_Digits']
            features = extract_features(url)
            df = pd.DataFrame(features, columns=feature_names)

            prediction = model.predict(df)
            probability = model.predict_proba(df)

            ml_prob = max(probability[0])
            confidence = str(round(ml_prob*100,2)) + "%"

            risk_score = calculate_risk(url, age, ml_prob)

            if risk_score >= 70:
                risk_level = "HIGH RISK 🔴"
            elif risk_score >= 40:
                risk_level = "MEDIUM RISK 🟠"
            else:
                risk_level = "LOW RISK 🟢"

            if prediction[0] == -1:
                result = "⚠ Phishing Website Detected (AI)"
            else:
                result = "✅ Legitimate Website"

        last_scan = {
            "url": url,
            "result": result,
            "confidence": confidence,
            "risk_score": risk_score,
            "risk_level": risk_level
        }

        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()
        cursor.execute("""
        INSERT INTO scans(url,result,confidence,risk_score,risk_level)
        VALUES(?,?,?,?,?)
        """,(url,result,confidence,str(risk_score),risk_level))
        conn.commit()
        conn.close()

    return render_template("index.html", result=result, confidence=confidence,
                           risk_score=risk_score, risk_level=risk_level)

# ---------------- EMAIL PAGE ----------------
@app.route("/email", methods=["GET","POST"])
def email_scan():
    result=""
    risk=""

    if request.method=="POST":
        message=request.form["message"]
        result,risk=analyze_email(message)

    return render_template("email.html", result=result, risk=risk)

# ---------------- HISTORY ----------------
@app.route("/history")
def history():
    conn = sqlite3.connect("scan_history.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY scan_time DESC")
    rows = cursor.fetchall()
    conn.close()
    return render_template("history.html", rows=rows)

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
