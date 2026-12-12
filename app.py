import io, json, os
from flask import Flask, jsonify, request, render_template, send_file, abort

from phishguard import db, risk, email_analyzer, report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB uploads
db.init_db()


@app.get("/")
def index():
    metrics = {}
    mp = os.path.join(os.path.dirname(__file__), "models", "metrics.json")
    if os.path.exists(mp):
        metrics = json.load(open(mp))
    return render_template("index.html", metrics=metrics)


@app.post("/api/analyze/url")
def analyze_url():
    url = ((request.get_json(silent=True) or {}).get("url") or "").strip()
    if not url or len(url) > 2048:
        return jsonify(error="Enter a URL (max 2048 characters)."), 400
    res = risk.assess_url(url)
    res["id"] = db.save(res)
    return jsonify(res)


@app.post("/api/analyze/email")
def analyze_email():
    raw = ""
    if "file" in request.files and request.files["file"].filename:
        raw = request.files["file"].read().decode("utf-8", errors="replace")
    else:
        raw = ((request.get_json(silent=True) or {}).get("text") or "")
    raw = raw.strip()
    if len(raw) < 10:
        return jsonify(error="Paste the email text or upload an .eml file."), 400
    res = email_analyzer.assess_email(raw[:200_000])
    res["id"] = db.save(res)
    return jsonify(res)


@app.get("/api/history")
def history():
    return jsonify(db.history())


@app.get("/api/analysis/<int:aid>")
def analysis(aid):
    a = db.get(aid) or abort(404)
    return jsonify(a)


@app.delete("/api/history")
def clear_history():
    db.clear()
    return jsonify(ok=True)


@app.get("/report/<int:aid>.pdf")
def pdf(aid):
    a = db.get(aid) or abort(404)
    return send_file(io.BytesIO(report.build_pdf(a)), mimetype="application/pdf",
                     download_name=f"phishguard-report-{aid}.pdf")


if __name__ == "__main__":
    app.run(debug=True)
