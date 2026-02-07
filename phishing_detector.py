import pandas as pd
import re
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier

# ---------------- LOAD DATASET ----------------
data = pd.read_csv("phishing.csv")

X = data[['URL_Length','Has_At','Has_Hyphen','Num_Dots','Has_HTTPS','Num_Digits']]
y = data['Result']

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train model
model = RandomForestClassifier(n_estimators=200)
model.fit(X_train, y_train)

print("AI Phishing Detection System Ready!")
print("Type a website URL to scan.")

# ---------------- FEATURE EXTRACTION ----------------
def extract_features(url):
    features = []

    # 1 URL length
    features.append(len(url))

    # 2 @ symbol
    features.append(1 if "@" in url else 0)

    # 3 hyphen in domain
    features.append(1 if "-" in url else 0)

    # 4 number of dots
    features.append(url.count("."))

    # 5 HTTPS
    features.append(1 if url.startswith("https") else 0)

    # 6 digits in URL
    features.append(sum(c.isdigit() for c in url))

    return [features]

# ---------------- RULE BASED DETECTION ----------------
def rule_based_check(url):
    suspicious_words = [
        "login","verify","update","secure","account","bank",
        "free","bonus","signin","confirm","password",
        "paypal","ebay","amazon","otp","wallet"
    ]

    # IP address detection
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        return True

    # very long URL
    if len(url) > 70:
        return True

    # suspicious keywords
    for word in suspicious_words:
        if word in url.lower():
            return True

    return False

# ---------------- SCANNER LOOP ----------------
feature_names = ['URL_Length','Has_At','Has_Hyphen','Num_Dots','Has_HTTPS','Num_Digits']

while True:
    url = input("\nEnter website URL: ")

    # 1 RULE BASED CHECK
    if rule_based_check(url):
        print("⚠ PHISHING WEBSITE DETECTED (Heuristic Analysis)")
        continue

    # 2 MACHINE LEARNING CHECK
    features = extract_features(url)
    features_df = pd.DataFrame(features, columns=feature_names)

    result = model.predict(features_df)
    probability = model.predict_proba(features_df)
    confidence = round(max(probability[0]) * 100, 2)

    if result[0] == -1:
        print(f"⚠ PHISHING WEBSITE DETECTED (AI) | Confidence: {confidence}%")
    else:
        print(f"✅ Legitimate Website | Confidence: {confidence}%")
