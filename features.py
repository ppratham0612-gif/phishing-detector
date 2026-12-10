import re
from urllib.parse import urlparse
import tldextract

def safe_parse(url):
    u = url if "://" in url else "http://" + url
    try:
        return urlparse(u), 0
    except ValueError:
        # broken URL (e.g. bad brackets): clean it and flag it
        return urlparse(u.replace("[", "").replace("]", "")), 1

def extract_features(url):
    url = str(url)
    parsed, parse_error = safe_parse(url)
    ext = tldextract.extract(url)
    host = parsed.netloc
    return {
        "url_length": len(url),
        "host_length": len(host),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special": len(re.findall(r"[@?=&%_~]", url)),
        "has_at": int("@" in url),
        "has_ip": int(bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host.split(":")[0]))),
        "num_subdomains": len(ext.subdomain.split(".")) if ext.subdomain else 0,
        "is_https": int(parsed.scheme == "https"),
        "path_length": len(parsed.path),
        "num_slashes": url.count("/"),
        "suspicious_words": int(bool(re.search(r"login|verify|secure|account|update|bank|paypal|signin", url.lower()))),
        "short_url": int(bool(re.search(r"bit\.ly|tinyurl|goo\.gl|t\.co", url))),
        "parse_error": parse_error,
    }