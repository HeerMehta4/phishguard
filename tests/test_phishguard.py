from app import app
from phishguard.features import extract_features, normalize_url, defang
from phishguard.risk import assess_url
from phishguard.email_analyzer import assess_email


def test_defang_and_normalize():
    assert defang("http://evil.com/a") == "hxxp://evil[.]com/a"
    assert normalize_url("hxxp://evil[.]com") == "http://evil.com"

def test_features_ip_and_at():
    assert extract_features("http://10.0.0.1/login")["has_ip_host"] == 1
    assert extract_features("https://paypal.com@evil.tk/")["has_at_symbol"] == 1

def test_legit_low_phish_high():
    assert assess_url("https://www.wikipedia.org/wiki/Python")["level"] == "Low"
    assert assess_url("http://paypal-secure-login-verify.xyz/confirm")["level"] == "High"

def test_email_phish_vs_clean():
    bad = assess_email("Dear Customer, your account has been suspended. Click here to verify your account immediately: http://secure-login.top/x")
    ok = assess_email("Hi, lunch tomorrow at 1pm? See the menu: https://www.wikipedia.org")
    assert bad["score"] > 50 and ok["level"] == "Low"

def test_api_roundtrip_and_pdf():
    c = app.test_client()
    r = c.post("/api/analyze/url", json={"url": "http://bit.ly/abc"}).get_json()
    assert 0 <= r["score"] <= 100 and r["id"]
    assert c.get(f"/report/{r['id']}.pdf").data.startswith(b"%PDF")
    assert c.post("/api/analyze/url", json={"url": ""}).status_code == 400
