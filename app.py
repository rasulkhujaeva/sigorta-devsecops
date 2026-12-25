import os
import secrets
import sqlite3

from flask import Flask, abort, g, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# Gizli anahtar koda yazilmaz: ortam degiskeninden gelir
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
DB = os.environ.get("DB_PATH", "/tmp/sigorta.db")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
    return g.db


@app.teardown_appcontext
def close_db(_error):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, password TEXT);
    CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY, user_id INTEGER, type TEXT);
    CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY, policy_id INTEGER, text TEXT);
    """)
    # Sadece demo icin ornek kullanicilar
    for uid, name, ptype in [(1, "ali", "Kasko"), (2, "ayse", "Saglik")]:
        conn.execute("INSERT OR IGNORE INTO users VALUES (?,?,?)",
                     (uid, name, generate_password_hash("demo1234")))
        conn.execute("INSERT OR IGNORE INTO policies VALUES (?,?,?)", (uid, uid, ptype))
    conn.commit()
    conn.close()


init_db()


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    # Baska bir siteden sahte form gonderilmesini engeller
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent.encode(), session.get("csrf", "").encode()):
            abort(400)


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; form-action 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,Segoe UI,sans-serif;background:#f1f5f9;color:#0f172a;min-height:100vh}
header{background:#0f3d6e;color:#fff;padding:16px 24px;display:flex;justify-content:space-between;align-items:center}
header strong{font-size:20px}
header form{display:flex;gap:12px;align-items:center}
main{max-width:960px;margin:32px auto;padding:0 20px}
h1{margin-bottom:4px}h2{margin:32px 0 12px;font-size:20px}
.muted{color:#64748b}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px;margin-top:20px}
.card{background:#fff;border-radius:14px;padding:24px;box-shadow:0 4px 18px rgba(15,61,110,.1)}
.card h3{margin:10px 0 4px}
.badge{display:inline-block;background:#dcfce7;color:#166534;border-radius:99px;padding:3px 12px;font-size:13px}
input{width:100%;padding:11px 12px;margin-top:12px;border:1px solid #cbd5e1;border-radius:8px;font-size:15px}
button{background:#1d6fd1;color:#fff;border:0;border-radius:8px;padding:11px 18px;font-size:15px;cursor:pointer;margin-top:12px}
button:hover{background:#155aab}
header button{margin:0;background:transparent;border:1px solid #fff}
.login{max-width:400px;margin:10vh auto;padding:0 20px;text-align:center}
.login button{width:100%}
table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:10px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere}
"""

LOGIN = """<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Güven Sigorta</title><link rel="stylesheet" href="/style.css"></head><body>
<div class="login"><div class="card">
<h1>Güven Sigorta</h1><p class="muted">Müşteri portalına giriş yapın</p>
<form method="post" action="/login">
<input type="hidden" name="csrf" value="{{ token }}">
<input name="name" placeholder="Kullanıcı adı" required>
<input name="password" type="password" placeholder="Şifre" required>
<button>Giriş yap</button></form></div></div></body></html>"""

HOME = """<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Policelerim</title><link rel="stylesheet" href="/style.css"></head><body>
<header><strong>Güven Sigorta</strong>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{ token }}">
<span>{{ user }}</span><button>Çıkış</button></form></header>
<main><h1>Hoş geldiniz</h1><p class="muted">Poliçelerinizi görüntüleyin ve hasar bildirin.</p>
<div class="grid">
{% for pid, ptype in policies %}
<div class="card"><span class="badge">Aktif</span>
<h3>{{ ptype }} Poliçesi</h3><p class="muted">Poliçe No: {{ pid }}</p>
<form method="post" action="/claim/{{ pid }}">
<input type="hidden" name="csrf" value="{{ token }}">
<input name="text" placeholder="Hasar açıklaması" maxlength="500" required>
<button>Hasar bildir</button></form></div>
{% endfor %}
</div>
<h2>Hasar başvurularım</h2><div class="card">
{% if claims %}<table><tr><th>No</th><th>Poliçe</th><th>Açıklama</th><th>Durum</th></tr>
{% for cid, ptype, text in claims %}<tr><td>{{ cid }}</td><td>{{ ptype }}</td><td>{{ text }}</td>
<td><span class="badge">Alındı</span></td></tr>{% endfor %}</table>
{% else %}<p class="muted">Henüz başvuru yok.</p>{% endif %}
</div></main></body></html>"""


@app.get("/style.css")
def style():
    return CSS, {"Content-Type": "text/css; charset=utf-8"}


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.get("/")
def home():
    if "uid" not in session:
        return render_template_string(LOGIN, token=csrf_token())
    uid = session["uid"]
    policies = db().execute("SELECT id, type FROM policies WHERE user_id = ?", (uid,)).fetchall()
    claims = db().execute(
        "SELECT c.id, p.type, c.text FROM claims c JOIN policies p ON p.id = c.policy_id WHERE p.user_id = ?",
        (uid,)).fetchall()
    return render_template_string(HOME, policies=policies, claims=claims, token=csrf_token(),
                                  user=session.get("name", ""))


@app.post("/login")
def login():
    # Parametreli sorgu (?) SQL Injection'i engeller
    row = db().execute("SELECT id, password FROM users WHERE name = ?",
                       (request.form.get("name", ""),)).fetchone()
    if not row or not check_password_hash(row[1], request.form.get("password", "")):
        abort(401)
    session.clear()
    session["uid"] = row[0]
    session["name"] = request.form["name"]
    return redirect("/")


@app.post("/claim/<int:policy_id>")
def claim(policy_id):
    # Yetki kontrolu: police bu kullaniciya mi ait?
    owned = db().execute("SELECT 1 FROM policies WHERE id = ? AND user_id = ?",
                         (policy_id, session.get("uid"))).fetchone()
    if not owned:
        abort(403)
    db().execute("INSERT INTO claims(policy_id, text) VALUES (?,?)",
                 (policy_id, request.form.get("text", "")[:500]))
    db().commit()
    return redirect("/")


# Monitoring & Logging
app.logger.setLevel("INFO")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.after_request
def log_request(resp):
    level = 30 if resp.status_code >= 400 else 20  # WARNING / INFO
    app.logger.log(level, "%s %s -> %s", request.method, request.path, resp.status_code)
    return resp
