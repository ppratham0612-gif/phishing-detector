
# Phishing Website Detection using ML

Detects phishing websites by analysing the URL.

## How it works
1. Extracts features from a URL (length, dots, hyphens, IP address, suspicious words, etc.)
2. A Random Forest model predicts the phishing probability
3. A FastAPI backend and a simple web page show the result

## Setup
pip install pandas scikit-learn tldextract joblib fastapi uvicorn

## Run
1. Download the "Phishing Site URLs" dataset from Kaggle as phishing_site_urls.csv
2. python prepare.py
3. python train.py
4. uvicorn app:app --reload
5. Open http://127.0.0.1:8000

## Tech
Python, scikit-learn, FastAPI