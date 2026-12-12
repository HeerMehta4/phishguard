"""URL feature extraction + human-readable findings.

IMPORTANT: everything here is STATIC analysis of the URL string.
No request is ever made to the URL, no DNS lookup, nothing is opened.
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse, parse_qs

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
MULTI_TLDS = {"co.uk", "org.uk", "com.au", "co.in", "org.in", "net.in", "gov.in",
              "ac.in", "co.jp", "com.br", "co.za", "com.sg"}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click",
                   "link", "work", "support", "live", "icu", "buzz", "rest", "country",
                   "monster", "cyou", "sbs"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy"}
KEYWORDS = ["login", "signin", "sign-in", "verify", "verification", "secure", "account",
            "update", "confirm", "banking", "password", "wallet", "suspend", "unlock",
            "billing", "invoice", "recover", "authenticate", "validate", "kyc"]
BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
          "instagram", "whatsapp", "linkedin", "dropbox", "docusign", "office365",
          "outlook", "dhl", "fedex", "usps", "irs", "sbi", "hdfc", "icici", "axis",
          "paytm", "phonepe", "flipkart", "airtel", "binance", "coinbase", "chase",
          "wellsfargo", "bankofamerica"]


def normalize_url(raw: str) -> str:
    """Clean up pasted/defanged URLs so they can be parsed. Never fetches anything."""
    u = raw.strip().strip("<>\"'")
    u = re.sub(r"^hxxp", "http", u, flags=re.I)
    u = u.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    return u


def defang(url: str) -> str:
    """Make a URL unclickable for safe display."""
    return re.sub(r"^http", "hxxp", url, flags=re.I).replace(".", "[.]")


def registered_domain(host: str) -> str:
    if not host or IP_RE.match(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def parse(url: str) -> dict:
    url = normalize_url(url)
    p = urlparse(url)
    host = (p.hostname or "").lower()
    reg = registered_domain(host)
    sub = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
    tld = reg.split(".")[-1] if reg and not IP_RE.match(reg) else ""
    return {"url": url, "p": p, "host": host, "reg": reg, "sub": sub, "tld": tld}


def _brand_mismatch(info: dict) -> str:
    """Return a brand name if it appears in host/path but the real domain isn't that brand's."""
    reg_label = info["reg"].split(".")[0] if info["reg"] else ""
    haystack = (info["host"] + info["p"].path).lower()
    for b in BRANDS:
        if b in haystack and reg_label != b:
            return b
    return ""


def extract_features(url: str) -> dict:
    info = parse(url)
    p, host, u = info["p"], info["host"], info["url"]
    host_labels = host.split(".") if host else []
    low = u.lower()
    letters_digits = sum(ch.isdigit() for ch in host)
    return {
        "url_length": len(u),
        "host_length": len(host),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "num_dots": u.count("."),
        "num_hyphens_host": host.count("-"),
        "num_digits_host": letters_digits,
        "digit_ratio_host": letters_digits / len(host) if host else 0,
        "subdomain_count": max(0, len(host_labels) - len(info["reg"].split("."))) if host else 0,
        "has_ip_host": int(bool(IP_RE.match(host))),
        "has_at_symbol": int("@" in p.netloc),
        "is_https": int(p.scheme == "https"),
        "non_standard_port": int(p.port not in (None, 80, 443)) if _safe_port(p) else 0,
        "suspicious_tld": int(info["tld"] in SUSPICIOUS_TLDS),
        "is_shortener": int(info["reg"] in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "keyword_count": sum(low.count(k) for k in KEYWORDS),
        "brand_mismatch": int(bool(_brand_mismatch(info))),
        "num_params": len(parse_qs(p.query)),
        "percent_encoded": u.count("%"),
        "redirect_in_query": int(bool(re.search(r"(url|redirect|next|goto|link)=https?", low))),
        "double_slash_in_path": int("//" in p.path),
        "host_entropy": entropy(host),
        "path_depth": p.path.count("/"),
    }


def _safe_port(p) -> bool:
    try:
        p.port
        return True
    except ValueError:
        return False


FEATURE_NAMES = list(extract_features("http://example.com/").keys())


def explain_url(url: str, f: dict) -> tuple[list[dict], int]:
    """Rule-based findings. Returns (findings, rule_score 0-100)."""
    info = parse(url)
    out, pts = [], 0

    def add(sev, title, detail, points):
        nonlocal pts
        out.append({"severity": sev, "title": title, "detail": detail})
        pts += points

    if f["has_ip_host"]:
        add("high", "Raw IP address instead of a domain",
            "Legitimate services almost always use a domain name. IP-based links are commonly used to hide the real destination.", 25)
    if f["has_at_symbol"]:
        add("high", "Contains '@' in the address",
            "Everything before '@' is ignored by browsers, so attackers put a trusted-looking name there to disguise the true host "
            f"('{info['host']}').", 25)
    if f["has_punycode"]:
        add("high", "Internationalised (punycode) domain",
            "Domains starting with 'xn--' can display look-alike characters that imitate well-known brands.", 20)
    brand = _brand_mismatch(info)
    if brand:
        add("high", f"Mentions '{brand}' but is not a {brand} domain",
            f"The real domain is '{info['reg']}'. Brand names placed in subdomains or paths are a classic impersonation trick.", 30)
    if f["suspicious_tld"]:
        add("medium", f"Uncommon top-level domain (.{info['tld']})",
            "This TLD is frequently abused because registration is cheap or free. Not malicious by itself.", 15)
    if f["is_shortener"]:
        add("medium", "URL shortener hides the destination",
            "You cannot tell where this link leads without following it. Use a trusted expander tool, do not click.", 15)
    if not f["is_https"]:
        add("medium", "Not using HTTPS",
            "Traffic is unencrypted. Note: HTTPS alone does NOT prove a site is safe; many phishing sites use it.", 10)
    if f["subdomain_count"] >= 3:
        add("medium", "Many subdomain levels",
            f"'{info['host']}' has {f['subdomain_count']} subdomain levels, often used to bury the real domain.", 12)
    if f["num_hyphens_host"] >= 3:
        add("medium", "Many hyphens in the domain",
            "Long hyphenated names (e.g. 'secure-login-verify-...') are typical of throwaway phishing domains.", 10)
    if f["keyword_count"] >= 2:
        add("medium", "Several sensitive keywords in the URL",
            "Words like login, verify, secure, account or update appear multiple times.", 15)
    elif f["keyword_count"] == 1:
        add("low", "Sensitive keyword in the URL",
            "A word like login/verify/account appears. Common on real sites too, so a weak signal.", 6)
    if f["non_standard_port"]:
        add("medium", "Non-standard port", "Normal websites use ports 80/443.", 10)
    if f["redirect_in_query"]:
        add("medium", "Redirect to another URL in the query string",
            "Open-redirect parameters can launder a malicious destination behind a trusted domain.", 12)
    if f["url_length"] > 120:
        add("medium", "Very long URL", f"{f['url_length']} characters; long URLs can hide the important part.", 10)
    elif f["url_length"] > 75:
        add("low", "Long URL", f"{f['url_length']} characters.", 5)
    if f["digit_ratio_host"] > 0.3 and not f["has_ip_host"]:
        add("low", "Domain contains many digits", "Auto-generated domains often include many numbers.", 8)
    if f["host_entropy"] > 3.8 and f["host_length"] > 14:
        add("low", "Domain looks randomly generated", "High character randomness in the host name.", 6)
    if f["percent_encoded"] >= 3:
        add("low", "Heavy percent-encoding", "May be used to obscure the true path or parameters.", 6)
    if not out:
        add("info", "No suspicious URL characteristics found",
            "This does not prove the link is safe. Brand-new phishing domains can look perfectly normal.", 0)
    return out, min(100, pts)
