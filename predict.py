import sys, joblib, pandas as pd
from features import extract_features

model = joblib.load("model.pkl")
url = sys.argv[1]
X = pd.DataFrame([extract_features(url)])
prob = model.predict_proba(X)[0][1]
print("PHISHING" if prob > 0.5 else "SAFE", f"({prob:.2%} phishing)")