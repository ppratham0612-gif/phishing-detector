from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import joblib, pandas as pd, tldextract
from datetime import datetime
from features import extract_features

app = FastAPI()
model = joblib.load("model.pkl")
history = []

TRUSTED = {"google.com", "github.com", "microsoft.com", "amazon.com", "youtube.com",
           "wikipedia.org", "linkedin.com", "instagram.com", "python.org"}

class Batch(BaseModel):
    urls: list[str]

def analyze(url):
    url = url.strip()
    f = extract_features(url)
    e = tldextract.extract(url)
    trusted = f"{e.domain}.{e.suffix}" in TRUSTED
    score = 2.0 if trusted else round(float(model.predict_proba(pd.DataFrame([f]))[0][1]) * 100, 1)
    label = "Phishing" if score >= 65 else "Suspicious" if score >= 35 else "Safe"
    checks = [
        ("Uses HTTPS", "Does not use HTTPS", bool(f["is_https"]), "HTTPS only encrypts the connection. Many phishing sites use it too."),
        ("No IP address as host", "Uses an IP address as host", not f["has_ip"], "Phishing sites often use raw IP addresses."),
        ("No '@' symbol", "Contains '@' symbol", not f["has_at"], "'@' can hide the real destination."),
        ("Normal URL length", "Very long URL", f["url_length"] < 75, "Long URLs can hide the real domain."),
        ("Few hyphens", "Many hyphens", f["num_hyphens"] < 3, "Fake domains often use many hyphens."),
        ("Few subdomains", "Many subdomains", f["num_subdomains"] < 3, "Many subdomains can imitate a real brand."),
        ("No suspicious words", "Suspicious words (login, verify, bank...)", not f["suspicious_words"], "Such words are used to scare users into clicking."),
        ("Not a short link", "Short link used", not f["short_url"], "Short links hide the real destination."),
    ]
    indicators = [{"name": ok_t if ok else warn_t, "ok": ok, "info": info} for ok_t, warn_t, ok, info in checks]
    warns = [i for i in indicators if not i["ok"]]
    if trusted:
        why = "This domain is on the trusted list, so it was marked safe without the model."
    else:
        why = f"The Random Forest model gave a phishing risk of {score}/100. "
        why += f"{len(warns)} warning pattern(s) found." if warns else "No strong rule-based warnings were found, so the score comes from the model."
    return {"score": score, "label": label, "why": why, "indicators": indicators}

def log(url, r):
    history.insert(0, {"url": url, "score": r["score"], "label": r["label"], "time": datetime.now().strftime("%H:%M:%S")})
    del history[50:]

@app.get("/api/scan")
def scan(url: str):
    r = analyze(url)
    log(url, r)
    return r

@app.post("/api/batch")
def batch(b: Batch):
    out = []
    for u in b.urls[:100]:
        if u.strip():
            r = analyze(u)
            log(u.strip(), r)
            out.append({"url": u.strip(), "score": r["score"], "label": r["label"]})
    return out

@app.get("/api/history")
def get_history():
    return history

@app.get("/check")
def check(url: str):
    r = analyze(url)
    return {"url": url, "phishing_probability": r["score"] / 100, "verdict": r["label"].lower()}

LAYOUT = r"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>PhishGuard</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:Arial;background:#0b1220;color:#e5e9f0;display:flex;min-height:100vh}
nav{width:210px;background:#0f1a2e;padding:20px;border-right:1px solid #1e2b45}
nav h3{margin:0 0 20px;color:#4da3ff}
nav a{display:block;padding:10px;color:#aab4c5;text-decoration:none;border-radius:6px;margin-bottom:4px}
nav a:hover{background:#1a2a47;color:#fff}
main{flex:1;padding:30px;max-width:900px}
input,textarea{width:100%;padding:12px;background:#0f1a2e;border:1px solid #2a3b5c;color:#fff;border-radius:6px;font-size:15px}
button{margin-top:10px;padding:10px 22px;background:#2f7bff;color:#fff;border:0;border-radius:6px;font-size:15px;cursor:pointer}
.card{background:#0f1a2e;border:1px solid #1e2b45;border-radius:10px;padding:18px;margin-top:18px}
.Safe{color:#3ddc84}.Suspicious{color:#ffb020}.Phishing{color:#ff4d4d}
.big{font-size:32px;font-weight:bold}
.bar{height:10px;border-radius:5px;background:linear-gradient(90deg,#3ddc84,#ffb020,#ff4d4d);position:relative;margin:12px 0}
.pin{position:absolute;top:-4px;width:4px;height:18px;background:#fff}
.ind{padding:8px 0;border-bottom:1px solid #1e2b45}.ok{color:#3ddc84}.warn{color:#ffb020}
small{color:#8895ad}table{width:100%;border-collapse:collapse}
td,th{padding:8px;border-bottom:1px solid #1e2b45;text-align:left;word-break:break-all}
</style></head><body>
<nav><h3>PhishGuard AI</h3><a href="/">URL Scanner</a><a href="/batch">Batch Scanner</a><a href="/history">Scan History</a><a href="/about">About</a></nav>
<main>{{BODY}}</main></body></html>"""

ESC = "const esc=s=>String(s).replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;'}[c]));"

SCAN = r"""<h2>URL Scanner</h2><small>URLs are analysed as text only - never visited.</small>
<input id="url" placeholder="Paste a URL here" style="margin-top:12px">
<button onclick="scan()">Scan</button><div id="out"></div>
<script>
async function scan(){
 const u=document.getElementById('url').value.trim(); if(!u)return;
 const d=await (await fetch('/api/scan?url='+encodeURIComponent(u))).json();
 const ind=d.indicators.map(i=>'<div class="ind"><span class="'+(i.ok?'ok':'warn')+'">'+(i.ok?'✔ ':'⚠ ')+i.name+'</span><br><small>'+i.info+'</small></div>').join('');
 document.getElementById('out').innerHTML=
 '<div class="card"><small>CLASSIFICATION</small><div class="big '+d.label+'">'+d.label+'</div>'+
 '<div>Risk score: <b>'+d.score+'</b> / 100</div><div class="bar"><div class="pin" style="left:'+d.score+'%"></div></div>'+
 '<small>Safe below 35 | Suspicious 35 to 65 | Phishing 65 and above</small></div>'+
 '<div class="card"><b>Why this result?</b><p>'+d.why+'</p><small>Model: Random Forest. The score is a model estimate, not a guarantee for real-world sites.</small></div>'+
 '<div class="card"><b>Warning indicators</b>'+ind+'</div>';
}
document.getElementById('url').addEventListener('keydown',e=>{if(e.key==='Enter')scan()});
</script>"""

BATCH = r"""<h2>Batch Scanner</h2><small>One URL per line (max 100).</small>
<textarea id="urls" rows="8" style="margin-top:12px"></textarea>
<button onclick="run()">Scan all</button><div id="out"></div>
<script>
ESC_JS
async function run(){
 const urls=document.getElementById('urls').value.split('\n').map(x=>x.trim()).filter(Boolean);
 if(!urls.length)return;
 const d=await (await fetch('/api/batch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({urls})})).json();
 document.getElementById('out').innerHTML='<div class="card"><table><tr><th>URL</th><th>Score</th><th>Result</th></tr>'+
 d.map(x=>'<tr><td>'+esc(x.url)+'</td><td>'+x.score+'</td><td class="'+x.label+'">'+x.label+'</td></tr>').join('')+'</table></div>';
}
</script>"""

HISTORY = r"""<h2>Scan History</h2><small>Last 50 scans (cleared when the server restarts).</small>
<div id="out"></div>
<script>
ESC_JS
(async()=>{
 const d=await (await fetch('/api/history')).json();
 document.getElementById('out').innerHTML='<div class="card"><table><tr><th>Time</th><th>URL</th><th>Score</th><th>Result</th></tr>'+
 d.map(x=>'<tr><td>'+x.time+'</td><td>'+esc(x.url)+'</td><td>'+x.score+'</td><td class="'+x.label+'">'+x.label+'</td></tr>').join('')+'</table></div>';
})();
</script>"""

ABOUT = r"""<h2>About</h2>
<div class="card"><p>PhishGuard AI detects phishing websites by analysing the URL text only. It never opens the link.</p>
<p><b>How it works:</b> the URL is converted into 15 numeric features, and a Random Forest model (trained on the Kaggle Phishing Site URLs dataset) gives a risk score.</p>
<p><b>Limits:</b> it does not check page content or domain age, so it can make mistakes.</p></div>"""

def page(body):
    return HTMLResponse(LAYOUT.replace("{{BODY}}", body.replace("ESC_JS", ESC)))

@app.get("/", response_class=HTMLResponse)
def home(): return page(SCAN)

@app.get("/batch", response_class=HTMLResponse)
def batch_page(): return page(BATCH)

@app.get("/history", response_class=HTMLResponse)
def history_page(): return page(HISTORY)

@app.get("/about", response_class=HTMLResponse)
def about(): return page(ABOUT)

