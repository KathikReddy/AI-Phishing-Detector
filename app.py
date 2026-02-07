from flask import Flask, render_template, request
import pandas as pd
import re
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier

app = Flask(__name__)

# -------- Train Model --------
data = pd.read_csv("phishing.csv")
X = data[['URL_Length','Has_At','Has_Hyphen','Num_Dots','Has_HTTPS','Num_Digits']]
y = data['Result']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)
model = RandomForestClassifier(n_estimators=200)
model.fit(X_train, y_train)

# -------- Feature Extraction --------
def extract_features(url):
    features = []
    features.append(len(url))
    features.append(1 if "@" in url else 0)
    features.append(1 if "-" in url else 0)
    features.append(url.count("."))
    features.append(1 if url.startswith("https") else 0)
    features.append(sum(c.isdigit() for c in url))
    return [features]

# -------- Rule Check --------
def rule_based_check(url):
    suspicious_words = ["login","verify","update","bank","secure","account","paypal","otp"]

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        return True

    if len(url) > 70:
        return True

    for word in suspicious_words:
        if word in url.lower():
            return True

    return False

# -------- Web Routes --------
@app.route("/", methods=["GET","POST"])
def home():
    result = ""
    confidence = ""

    if request.method == "POST":
        url = request.form["url"]

        if rule_based_check(url):
            result = "⚠ Phishing Website Detected (Heuristic)"
            confidence = "High Risk"
        else:
            feature_names = ['URL_Length','Has_At','Has_Hyphen','Num_Dots','Has_HTTPS','Num_Digits']
            features = extract_features(url)
            df = pd.DataFrame(features, columns=feature_names)

            prediction = model.predict(df)
            probability = model.predict_proba(df)
            confidence = str(round(max(probability[0])*100,2)) + "%"

            if prediction[0] == -1:
                result = "⚠ Phishing Website Detected (AI)"
            else:
                result = "✅ Legitimate Website"

    return render_template("index.html", result=result, confidence=confidence)

if __name__ == "__main__":
    app.run(debug=True)
