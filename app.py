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


LOGIN = """<!doctype html><title>Sigorta</title><h1>Sigorta Giris</h1>
<form method="post" action="/login">
<input type="hidden" name="csrf" value="{{ token }}">
<input name="name" placeholder="kullanici">
<input name="password" type="password" placeholder="sifre">
<button>Giris</button></form>"""

HOME = """<!doctype html><title>Policelerim</title><h1>Policelerim</h1>
{% for pid, ptype in policies %}
<h2>#{{ pid }} {{ ptype }}</h2>
<form method="post" action="/claim/{{ pid }}">
<input type="hidden" name="csrf" value="{{ token }}">
<input name="text" placeholder="Hasar aciklamasi" required>
<button>Hasar bildir</button></form>
{% endfor %}
<h2>Hasar basvurulari</h2>
<ul>{% for c in claims %}<li>{{ c[0] }}</li>{% endfor %}</ul>"""


@app.get("/")
def home():
    if "uid" not in session:
        return render_template_string(LOGIN, token=csrf_token())
    uid = session["uid"]
    policies = db().execute("SELECT id, type FROM policies WHERE user_id = ?", (uid,)).fetchall()
    claims = db().execute(
        "SELECT c.text FROM claims c JOIN policies p ON p.id = c.policy_id WHERE p.user_id = ?",
        (uid,)).fetchall()
    return render_template_string(HOME, policies=policies, claims=claims, token=csrf_token())


@app.post("/login")
def login():
    # Parametreli sorgu (?) SQL Injection'i engeller
    row = db().execute("SELECT id, password FROM users WHERE name = ?",
                       (request.form.get("name", ""),)).fetchone()
    if not row or not check_password_hash(row[1], request.form.get("password", "")):
        abort(401)
    session.clear()
    session["uid"] = row[0]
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
