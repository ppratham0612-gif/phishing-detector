from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import joblib, pandas as pd, tldextract
from features import extract_features

app = FastAPI()
model = joblib.load("model.pkl")

TRUSTED = {"google.com", "github.com", "microsoft.com", "amazon.com",
           "youtube.com", "wikipedia.org", "linkedin.com", "instagram.com"}

def is_trusted(url):
    e = tldextract.extract(url)
    return f"{e.domain}.{e.suffix}" in TRUSTED

@app.get("/check")
def check(url: str):
    if is_trusted(url):
        return {"url": url, "phishing_probability": 0.0, "verdict": "safe"}
    prob = float(model.predict_proba(pd.DataFrame([extract_features(url)]))[0][1])
    return {"url": url, "phishing_probability": round(prob, 2),
            "verdict": "phishing" if prob > 0.5 else "safe"}

PAGE = """
<!DOCTYPE html>
<html>
<head>
<title>Phishing URL Detector</title>
<style>
  body { font-family: Arial; max-width: 600px; margin: 60px auto; padding: 0 20px; }
  input { width: 100%; padding: 12px; font-size: 16px; box-sizing: border-box; }
  button { margin-top: 12px; padding: 12px 24px; font-size: 16px; cursor: pointer; }
  #result { margin-top: 24px; padding: 16px; border-radius: 8px; font-size: 18px; display: none; }
  .safe { background: #d4f8d4; }
  .phishing { background: #fcd4d4; }
</style>
</head>
<body>
  <h2>Phishing URL Detector</h2>
  <input id="url" placeholder="Paste a URL here">
  <button onclick="check()">Check</button>
  <div id="result"></div>
<script>
async function check() {
  const url = document.getElementById("url").value.trim();
  if (!url) return;
  const r = await fetch("/check?url=" + encodeURIComponent(url));
  const d = await r.json();
  const box = document.getElementById("result");
  box.style.display = "block";
  box.className = d.verdict;
  box.innerText = d.verdict.toUpperCase() + " (" + Math.round(d.phishing_probability * 100) + "% phishing)";
}
</script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE