"""Generates a SYNTHETIC starter dataset (data/urls.csv) so the project runs end-to-end.

Metrics measured on synthetic data are optimistic. For your final report, replace
data/urls.csv with a real labeled dataset (see README: PhishTank, OpenPhish,
Kaggle 'Phishing Site URLs', UCI Phishing Websites) with columns: url,label (1=phishing, 0=legit).
"""
import random, string
import pandas as pd

random.seed(7)
LEGIT = ["google.com", "wikipedia.org", "github.com", "stackoverflow.com", "amazon.in", "flipkart.com",
         "irctc.co.in", "sbi.co.in", "hdfcbank.com", "icicibank.com", "paytm.com", "microsoft.com",
         "apple.com", "linkedin.com", "youtube.com", "nytimes.com", "bbc.co.uk", "python.org",
         "mozilla.org", "reddit.com", "twitter.com", "netflix.com", "paypal.com", "dropbox.com",
         "medium.com", "coursera.org", "nptel.ac.in", "ndtv.com", "thehindu.com", "zoho.com",
         "cloudflare.com", "adobe.com", "spotify.com", "whatsapp.com", "instagram.com", "ebay.com"]
LEGIT_SUB = ["www", "mail", "accounts", "support", "docs", "blog", "login", "secure", "m", "help", ""]
LEGIT_PATH = ["", "/", "/about", "/products/{n}", "/search?q={w}", "/docs/{w}/intro", "/blog/{n}/{w}-{w2}",
              "/login", "/account/settings", "/help/article/{n}", "/signin?continue=https%3A%2F%2Fmyaccount",
              "/wiki/{w}", "/watch?v={r}", "/user/{w}/profile", "/en/{w}/index.html", "/news/{n}"]
WORDS = ["python", "travel", "recipes", "career", "finance", "cricket", "science", "weather", "movies", "policy"]
BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook", "sbi", "hdfc", "icici",
          "paytm", "whatsapp", "dhl", "fedex", "instagram", "linkedin", "flipkart", "binance"]
BAD_TLD = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "support", "live", "icu", "buzz", "work", "com", "net", "info", "online", "site"]
KW = ["login", "verify", "secure", "account", "update", "confirm", "signin", "banking", "unlock", "validate", "kyc"]
SHORT = ["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd"]


def rnd(n, chars=string.ascii_lowercase + string.digits):
    return "".join(random.choice(chars) for _ in range(n))


def legit():
    d = random.choice(LEGIT); s = random.choice(LEGIT_SUB)
    host = f"{s}.{d}" if s else d
    path = random.choice(LEGIT_PATH).format(n=random.randint(1, 99999), w=random.choice(WORDS),
                                            w2=random.choice(WORDS), r=rnd(11))
    scheme = "https" if random.random() < 0.93 else "http"
    if random.random() < 0.06:   # shorteners are used by legit senders too
        return f"{random.choice(['http', 'https'])}://{random.choice(SHORT)}/{rnd(7)}"
    return f"{scheme}://{host}{path}"


def phish():
    b = random.choice(BRANDS); k1, k2 = random.sample(KW, 2); t = random.choice(BAD_TLD)
    scheme = "https" if random.random() < 0.55 else "http"   # many phishing sites DO use https
    kind = random.choice(["hyphen", "subdomain", "ip", "at", "random", "short", "punny", "path", "typo"])
    page = random.choice(["login.php", "verify.html", "index.php", "signin", "confirm.aspx", "secure/update"])
    if kind == "hyphen":
        return f"{scheme}://{b}-{k1}-{k2}.{t}/{page}"
    if kind == "subdomain":
        return f"{scheme}://{b}.{k1}.{rnd(random.randint(5, 9))}.{t}/{k2}/{page}"
    if kind == "ip":
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{b}/{k1}/{page}"
    if kind == "at":
        return f"{scheme}://{b}.com@{rnd(8)}.{t}/{page}"
    if kind == "random":
        return f"{scheme}://{rnd(random.randint(10, 18))}.{t}/wp-includes/{k1}/{page}?id={rnd(24)}&session={rnd(16)}"
    if kind == "short":
        return f"{scheme}://{random.choice(SHORT)}/{rnd(7)}"
    if kind == "punny":
        return f"{scheme}://xn--{b}-{rnd(5)}.{t}/{page}"
    if kind == "path":
        return f"{scheme}://{rnd(random.randint(6, 11))}.{t}/{b}/{k1}/{page}"
    return f"{scheme}://{b.replace('a','4',1).replace('o','0',1)}{random.choice(['','-'])}{k1}.{t}/{page}"  # typo


rows = [(legit(), 0) for _ in range(3000)] + [(phish(), 1) for _ in range(3000)]
# small amount of label noise so the demo isn't trivially perfect
for i in random.sample(range(len(rows)), 60):
    rows[i] = (rows[i][0], 1 - rows[i][1])
random.shuffle(rows)
pd.DataFrame(rows, columns=["url", "label"]).drop_duplicates("url").to_csv("data/urls.csv", index=False)
print("wrote data/urls.csv with", len(rows), "rows (synthetic)")
