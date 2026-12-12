const $ = (id) => document.getElementById(id);
const SAMPLE_URL = "http://paypal-secure-login-verify.xyz/confirm/signin.php?id=48213";
const SAMPLE_EMAIL = `From: "PayPal Security" <support@paypa1-secure-alerts.top>
Reply-To: helpdesk@mailbox-collect.xyz
Subject: URGENT: Your account has been suspended
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Content-Type: text/html

<html><body>Dear Customer,<br>
Your bank account has been suspended due to unauthorized activity. Click here to verify your account immediately or it will be permanently closed within 24 hours!!!<br>
<a href="http://paypal-verify-login.secure.xk3j9.top/signin.php">https://www.paypal.com/myaccount</a>
</body></html>`;

/* ---------- tabs ---------- */
function showTab(which) {
  for (const t of ["url", "email"]) {
    $("tab-" + t).setAttribute("aria-selected", String(t === which));
    $("pane-" + t).hidden = t !== which;
  }
  setError("");
}
$("tab-url").onclick = () => showTab("url");
$("tab-email").onclick = () => showTab("email");
$("sample-url").onclick = () => { $("url-input").value = SAMPLE_URL; };
$("sample-email").onclick = () => { $("email-input").value = SAMPLE_EMAIL; };
$("eml-file").onchange = (e) => {
  const f = e.target.files[0]; if (!f) return;
  const r = new FileReader();
  r.onload = () => { $("email-input").value = r.result; };
  r.readAsText(f);
};

function setError(msg) { const e = $("error"); e.textContent = msg; e.hidden = !msg; }

/* ---------- API ---------- */
async function post(path, body, btn) {
  setError(""); btn.disabled = true;
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || "Analysis failed.");
    render(data); loadHistory();
  } catch (err) { setError(err.message); }
  finally { btn.disabled = false; }
}
$("btn-url").onclick = () => post("/api/analyze/url", { url: $("url-input").value }, $("btn-url"));
$("url-input").onkeydown = (e) => { if (e.key === "Enter") $("btn-url").click(); };
$("btn-email").onclick = () => post("/api/analyze/email", { text: $("email-input").value }, $("btn-email"));

/* ---------- gauge ---------- */
function arc(a0, a1, r = 84, cx = 100, cy = 100) {
  const p = (a) => [cx + r * Math.cos(Math.PI * (1 - a / 100)), cy - r * Math.sin(Math.PI * (1 - a / 100))];
  const [x0, y0] = p(a0), [x1, y1] = p(a1);
  return `M${x0.toFixed(1)} ${y0.toFixed(1)} A${r} ${r} 0 0 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`;
}
function gauge(score, level) {
  const col = { Low: "var(--low)", Medium: "var(--med)", High: "var(--high)" };
  $("gauge").innerHTML = `
    <path d="${arc(0, 29.5)}" stroke="var(--low)" stroke-width="14" fill="none" opacity=".35"/>
    <path d="${arc(30.5, 59.5)}" stroke="var(--med)" stroke-width="14" fill="none" opacity=".35"/>
    <path d="${arc(60.5, 100)}" stroke="var(--high)" stroke-width="14" fill="none" opacity=".35"/>
    <path d="${arc(0, Math.max(score, 1))}" stroke="${col[level]}" stroke-width="14" fill="none" stroke-linecap="butt"/>
    <g id="needle" style="transform-origin:100px 100px;transform:rotate(-90deg)">
      <line x1="100" y1="100" x2="100" y2="30" stroke="var(--ink)" stroke-width="3" stroke-linecap="round"/>
      <circle cx="100" cy="100" r="6" fill="var(--ink)"/>
    </g>
    <text x="100" y="116" text-anchor="middle" font-size="15" font-weight="600" fill="var(--ink)" font-family="var(--font)">${score} / 100</text>`;
  requestAnimationFrame(() => requestAnimationFrame(() => {
    $("needle").style.transform = `rotate(${score * 1.8 - 90}deg)`;
  }));
}

/* ---------- render ---------- */
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
function render(a) {
  $("empty").hidden = true; $("result").hidden = false;
  gauge(a.score, a.level);
  $("level").textContent = a.level + " risk"; $("level").className = "level " + a.level;
  $("score-sub").textContent = a.ml_probability != null
    ? `Risk estimate · model probability ${(a.ml_probability * 100).toFixed(0)}% · rules ${a.rule_score}/100`
    : `Risk estimate · rules ${a.rule_score}/100`;
  $("subject").textContent = a.defanged || a.subject || a.input;

  const fl = $("findings"); fl.replaceChildren();
  for (const f of a.findings) {
    const li = el("li", f.severity), b = el("b");
    b.append(el("span", "sev " + f.severity, f.severity), document.createTextNode(f.title));
    li.append(b, el("span", "d", f.detail)); fl.append(li);
  }
  const lb = $("links-block"), ll = $("links"); ll.replaceChildren();
  lb.hidden = !(a.links && a.links.length);
  for (const l of a.links || []) {
    const li = el("li"); li.append(el("span", "mono", l.defanged), document.createTextNode(" "), el("span", "pill " + l.level, `${l.level} · ${l.score}`));
    ll.append(li);
  }
  const rl = $("recs"); rl.replaceChildren();
  for (const r of a.recommendations) rl.append(el("li", null, r));
  $("pdf-link").href = `/report/${a.id}.pdf`;
  $("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ---------- history ---------- */
async function loadHistory() {
  const rows = await (await fetch("/api/history")).json();
  const tb = $("history-body"); tb.replaceChildren();
  $("hist-empty").hidden = rows.length > 0;
  for (const r of rows) {
    const tr = el("tr");
    const item = el("td", "item mono", r.preview); item.title = r.preview;
    const view = el("button", "ghost small", "View"); view.onclick = async () => render(await (await fetch("/api/analysis/" + r.id)).json());
    const v = el("td"); v.append(view);
    const pill = el("td"); pill.append(el("span", "pill " + r.level, r.level));
    tr.append(el("td", null, new Date(r.created).toLocaleString()), el("td", null, r.kind), item, el("td", null, r.score), pill, v);
    tb.append(tr);
  }
}
$("clear-history").onclick = async () => {
  if (!confirm("Delete all saved analyses?")) return;
  await fetch("/api/history", { method: "DELETE" }); loadHistory();
};
loadHistory();
