"""Email analysis: wording, header and link checks. Text only - nothing is ever opened or fetched."""
import re
from email import message_from_string, policy
from email.utils import parseaddr
from html import unescape

from .features import registered_domain, defang, BRANDS, parse
from .risk import assess_url, level_for, recommendations

# (category, weight, title, patterns) - each category counts once
PHRASES = [
    ("urgency", 8, "Creates artificial urgency",
     [r"immediately", r"urgent(ly)?", r"within \d+ ?(hours|hrs|minutes)", r"act now", r"final notice",
      r"expires? (today|soon|in)", r"last warning", r"right away", r"as soon as possible"]),
    ("credentials", 14, "Asks you to verify or provide sensitive information",
     [r"verify your (account|identity|password|details|information)",
      r"confirm your (account|identity|password|details|information)",
      r"(enter|provide|update|re-?enter) your (password|pin|otp|card|bank|credentials|details)",
      r"social security", r"\botp\b", r"\bcvv\b", r"\bkyc\b", r"login credentials"]),
    ("threat", 12, "Threatens account suspension or penalties",
     [r"(account|card|access|profile).{0,40}(suspended|locked|blocked|disabled|terminated|closed|restricted)",
      r"will be (suspended|blocked|closed|terminated|deactivated)",
      r"unauthori[sz]ed (login|activity|access|transaction)", r"legal action", r"permanently (closed|deleted)"]),
    ("click", 8, "Pushes you to click a link",
     [r"click (here|the link|below|on the link)", r"log ?in (here|now|below)", r"follow (this|the) link",
      r"tap (here|the link)", r"click the button"]),
    ("reward", 10, "Offers an unexpected prize, refund or reward",
     [r"you('ve| have) (won|been selected)", r"claim your (prize|reward|refund|gift)", r"lottery",
      r"refund of", r"cash ?back", r"congratulations"]),
    ("generic", 5, "Generic greeting instead of your name",
     [r"dear (customer|user|client|member|account holder|sir|madam|valued)", r"valued customer"]),
    ("payment", 8, "Unusual payment method or request",
     [r"gift cards?", r"wire transfer", r"bitcoin", r"crypto(currency)?", r"\bupi (pin|id)\b"]),
    ("attachment", 6, "Pressures you to open an attachment",
     [r"see (the )?attached", r"open the attachment", r"enable (macros|content|editing)"]),
]
URL_RE = re.compile(r"""(?:https?://|hxxps?://|www\.)[^\s<>"'\)\]]+""", re.I)
ANCHOR_RE = re.compile(r"""<a\s[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")


def _split_message(raw: str):
    """Return (headers dict, plain_text, html). Works with a full .eml or just pasted body text."""
    headers, text, html = {}, raw, ""
    head = raw[:3000]
    if re.search(r"^(From|Subject|Reply-To|Return-Path|Received|Authentication-Results):", head, re.M | re.I):
        try:
            msg = message_from_string(raw, policy=policy.default)
            headers = {k.lower(): str(v) for k, v in msg.items()}
            tparts, hparts = [], []
            for part in (msg.walk() if msg.is_multipart() else [msg]):
                ct = part.get_content_type()
                if ct in ("text/plain", "text/html"):
                    try:
                        body = part.get_content()
                    except Exception:
                        continue
                    (hparts if ct == "text/html" else tparts).append(body)
            html = "\n".join(hparts)
            text = "\n".join(tparts) or unescape(TAG_RE.sub(" ", html))
        except Exception:
            pass
    elif "<a " in raw.lower() or "<html" in raw.lower():
        html, text = raw, unescape(TAG_RE.sub(" ", raw))
    return headers, text, html


def assess_email(raw: str) -> dict:
    headers, text, html = _split_message(raw)
    findings, pts = [], 0
    subject = headers.get("subject", "")
    body = f"{subject}\n{text}"

    # ---- wording ----
    for cat, weight, title, pats in PHRASES:
        hits = []
        for p in pats:
            for m in re.finditer(p, body, re.I):
                hits.append(m.group(0).strip())
        if hits:
            uniq = list(dict.fromkeys(h.lower() for h in hits))[:4]
            sev = "high" if weight >= 12 else "medium" if weight >= 8 else "low"
            findings.append({"severity": sev, "title": title,
                             "detail": "Matched wording: " + ", ".join(f"\u201c{u}\u201d" for u in uniq)})
            pts += weight

    letters = [c for c in text if c.isalpha()]
    if len(letters) > 40 and sum(c.isupper() for c in letters) / len(letters) > 0.3:
        findings.append({"severity": "low", "title": "Excessive capital letters", "detail": "Shouting text is a common pressure tactic."})
        pts += 4
    if body.count("!") >= 3:
        findings.append({"severity": "low", "title": "Many exclamation marks", "detail": f"{body.count('!')} found."})
        pts += 3

    # ---- headers ----
    if headers:
        name, addr = parseaddr(headers.get("from", ""))
        from_dom = addr.split("@")[-1].lower() if "@" in addr else ""
        from_reg = registered_domain(from_dom)
        rt = parseaddr(headers.get("reply-to", ""))[1]
        if rt and "@" in rt and registered_domain(rt.split("@")[-1].lower()) != from_reg:
            findings.append({"severity": "high", "title": "Reply-To differs from sender",
                             "detail": f"Sent from {from_dom} but replies go to {rt.split('@')[-1]}."})
            pts += 15
        lname = name.lower()
        for b in BRANDS:
            if b in lname and from_reg.split(".")[0] != b:
                findings.append({"severity": "high", "title": f"Display name claims '{b}' but sender domain is {from_dom}",
                                 "detail": "Display names are trivial to fake. Check the actual address."})
                pts += 20
                break
        auth = headers.get("authentication-results", "").lower()
        for mech in ("spf", "dkim", "dmarc"):
            if re.search(rf"{mech}=(fail|softfail|none|permerror)", auth):
                findings.append({"severity": "medium", "title": f"{mech.upper()} check did not pass",
                                 "detail": "The sending server could not prove it is authorised to send for this domain."})
                pts += 8
    else:
        findings.append({"severity": "info", "title": "No email headers supplied",
                         "detail": "Sender, Reply-To and SPF/DKIM checks were skipped. Upload the full .eml for deeper analysis."})

    # ---- links ----
    mismatches = []
    for href, label in ANCHOR_RE.findall(html):
        shown = unescape(TAG_RE.sub("", label)).strip()
        m = URL_RE.search(shown) or re.search(r"\b[\w-]+(\.[\w-]+)+\b", shown)
        if m and parse(href)["reg"] and parse(m.group(0))["reg"] != parse(href)["reg"]:
            mismatches.append((shown, href))
    if mismatches:
        s, h = mismatches[0]
        findings.append({"severity": "high", "title": "Link text does not match the real destination",
                         "detail": f"Shows \u201c{s[:60]}\u201d but points to {defang(h)[:80]}."})
        pts += 25

    urls = {u for _, u in [(None, h) for h, _ in ANCHOR_RE.findall(html)]}
    urls |= {m.rstrip(".,;:!?") for m in URL_RE.findall(text)}
    urls = [u for u in urls if not u.lower().startswith(("mailto:", "tel:"))][:10]
    url_results = [assess_url(u) for u in sorted(urls)]
    max_url = max((r["score"] for r in url_results), default=0)
    if url_results:
        worst = max(url_results, key=lambda r: r["score"])
        findings.append({"severity": "info", "title": f"{len(url_results)} link(s) analysed",
                         "detail": f"Highest-risk link: {worst['defanged'][:90]} (score {worst['score']}). Links were NOT opened."})

    rule_score = min(100, pts)
    score = min(100, round(rule_score + 0.6 * max_url))
    lvl = level_for(score)
    return {
        "type": "email", "input": (subject or text.strip()[:120] or "(empty)"), "subject": subject,
        "score": score, "level": lvl, "rule_score": rule_score, "ml_probability": None,
        "findings": findings, "recommendations": recommendations(lvl, "email"),
        "links": [{"defanged": r["defanged"], "score": r["score"], "level": r["level"],
                   "findings": [f for f in r["findings"] if f["severity"] != "info"][:4]} for r in url_results],
    }
