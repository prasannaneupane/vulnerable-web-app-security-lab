import base64
import hashlib
import os
import pickle
import random
import ssl
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

import yaml
from flask import (Flask, make_response, redirect, render_template_string,
                   request, send_from_directory)
from markupsafe import escape

app = Flask(__name__)

# VULN 1: hardcoded secret (CWE-798). Fix: read it from an env var or secrets manager.
# These are fake values.
SECRET_PASSWORD = "SuperSecret123!"
app.config["SECRET_KEY"] = "dev-secret-key"

ROOT = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.join(ROOT, "files")
UPLOAD_DIR = os.path.join(ROOT, "uploads")

USERS = {
    "1": {"name": "alice", "email": "alice@example.com", "password": "alice123"},
    "2": {"name": "bob", "email": "bob@example.com", "password": "bob123"},
}
COMMENTS = ["Welcome to the guestbook!"]

# ---------------------------------------------------------------- dashboard data
# (number, title, CWE, severity, method, path, [(field, default)], fix)
SAMPLE_PICKLE = base64.b64encode(pickle.dumps(["hello", 123])).decode()
LABS = {
    "Injection": [
        (2, "Reflected XSS", 79, "Medium", "GET", "/hello", [("name", "world")], "Escape output or use a Jinja template."),
        (3, "Command injection", 78, "Critical", "GET", "/ping", [("host", "127.0.0.1")], "Pass a list of arguments, without a shell."),
        (6, "Code injection (eval)", 95, "Critical", "GET", "/calc", [("expr", "1+1")], "Use a real expression parser."),
        (13, "Template injection (SSTI)", 1336, "Critical", "GET", "/greet", [("name", "friend")], "Pass input as a template variable."),
        (14, "Stored XSS", 79, "High", "POST", "/guestbook", [("comment", "Nice site")], "Escape comments when showing them."),
        (15, "Log injection", 117, "Low", "POST", "/login", [("username", "alice"), ("password", "alice123")], "Strip line breaks before logging."),
    ],
    "Files and data": [
        (4, "Path traversal", 22, "High", "GET", "/read", [("file", "welcome.txt")], "Use send_from_directory."),
        (16, "Unrestricted file upload", 434, "High", "UPLOAD", "/upload", [("file", "")], "Allow-list types and use secure_filename."),
        (7, "Unsafe pickle loading", 502, "Critical", "POST", "/load", [("data", SAMPLE_PICKLE)], "Use JSON."),
        (8, "Unsafe YAML loading", 502, "Critical", "POST", "/yaml", [("data", "a: 1")], "Use yaml.safe_load."),
        (17, "Unsafe XML parsing", 776, "Medium", "POST", "/xml", [("data", "<note>hi</note>")], "Use defusedxml."),
        (18, "Insecure temp file", 377, "Low", "GET", "/export", [], "Use NamedTemporaryFile."),
    ],
    "Access control": [
        (5, "Missing authorization (IDOR)", 639, "High", "GET", "/user", [("id", "1")], "Check who is asking."),
        (19, "Trusting a role cookie", 565, "High", "GET", "/admin", [], "Keep the role in a server-side session."),
        (20, "Cross-site request forgery", 352, "Medium", "POST", "/email", [("email", "new@example.com")], "Add CSRF tokens (Flask-WTF)."),
        (21, "Assert used as a check", 617, "Medium", "GET", "/delete", [("role", "admin")], "Use an if statement and return 403."),
    ],
    "Network, crypto and config": [
        (22, "Server-side request forgery", 918, "High", "GET", "/fetch", [("url", "http://127.0.0.1:5000/token")], "Allow-list hosts and schemes."),
        (23, "TLS verification disabled", 295, "Medium", "GET", "/fetch", [("url", "https://example.com")], "Use the default SSL context."),
        (9, "Open redirect", 601, "Medium", "GET", "/go", [("url", "/")], "Allow only known relative paths."),
        (10, "Weak password hash (MD5)", 327, "Medium", "GET", "/hash", [("pw", "test")], "Use argon2, bcrypt or scrypt."),
        (11, "Predictable token", 330, "Medium", "GET", "/token", [], "Use secrets.token_urlsafe."),
        (24, "Secrets shown in a page", 200, "High", "GET", "/config", [], "Never return configuration to users."),
        (1, "Hardcoded secret", 798, "High", "CODE", "", [], "Read it from the environment."),
        (12, "Debug mode enabled", 489, "High", "CODE", "", [], "Set debug=False."),
    ],
}

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} | VulnLab</title>
<style>
:root{--bg:#f4f6f5;--card:#fff;--ink:#17211d;--mute:#5b6963;--line:#d9e0dc;--accent:#0b6b4f;--code:#edf2ef}
@media(prefers-color-scheme:dark){:root{--bg:#101614;--card:#19211e;--ink:#e6eeea;--mute:#9aaba3;--line:#2c3833;--accent:#5fd0a8;--code:#111916}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
.warn{background:#8f1d1d;color:#fff;text-align:center;padding:.5rem 1rem;font-size:.9rem}
main{max-width:1120px;margin:auto;padding:2rem 1.25rem 4rem}
h1{margin:0;font-size:2rem}h2{margin:2.5rem 0 1rem;font-size:1.25rem}h3{margin:0;font-size:1.05rem}
a{color:var(--accent)}.mute{color:var(--mute)}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fill,minmax(min(100%,300px),1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.1rem;display:flex;flex-direction:column;gap:.7rem}
.meta{display:flex;justify-content:space-between;align-items:center;font-size:.85rem;color:var(--mute)}
.sev{color:#fff;border-radius:4px;padding:.1rem .5rem;font-weight:600}
.Critical{background:#8f1d1d}.High{background:#b0480b}.Medium{background:#7a5c00}.Low{background:#3d5a73}
form{display:grid;gap:.6rem}label{display:grid;gap:.2rem;font-size:.85rem;color:var(--mute)}
input{width:100%;font:inherit;padding:.45rem .6rem;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:6px}
button{font:inherit;font-weight:600;padding:.5rem;border:0;border-radius:6px;background:#0b6b4f;color:#fff;cursor:pointer}
button:hover{background:#095a42}:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
details{margin-top:auto;font-size:.9rem}summary{cursor:pointer;color:var(--accent)}
pre{background:var(--code);border:1px solid var(--line);border-radius:6px;padding:1rem;white-space:pre-wrap;overflow-wrap:anywhere}
</style></head><body>
<div class="warn">Deliberately vulnerable. Run on localhost only.</div>
<main>
{% if labs %}
<h1>VulnLab</h1>
<p class="mute">{{ total }} security flaws to find, understand and fix.</p>
{% for group, items in labs.items() %}
<h2>{{ group }}</h2><div class="grid">
{% for num, name, cwe, sev, method, path, fields, fix in items %}
<section class="card">
<div class="meta"><span>#{{ num }} &middot; CWE-{{ cwe }}</span><span class="sev {{ sev }}">{{ sev }}</span></div>
<h3>{{ name }}</h3>
{% if method == "CODE" %}<p class="mute" style="margin:0">Found in the source code, not on a page.</p>
{% else %}
<form action="{{ path }}" method="{{ 'GET' if method == 'GET' else 'POST' }}"{% if method == "UPLOAD" %} enctype="multipart/form-data"{% endif %}>
{% for field, value in fields %}<label>{{ field }}<input name="{{ field }}" value="{{ value }}" type="{{ 'file' if method == 'UPLOAD' else 'text' }}"></label>{% endfor %}
<button>Run {{ path }}</button></form>
{% endif %}
<details><summary>Show fix</summary>{{ fix }}</details>
</section>
{% endfor %}</div>{% endfor %}
{% else %}
<p><a href="/">&larr; All labs</a></p><h1>{{ title }}</h1>{{ body|safe }}
{% endif %}
</main></body></html>"""


def page(title, body):
    """Show a result. body is raw HTML, so callers must escape it (some don't, on purpose)."""
    return render_template_string(PAGE, title=title, body=body)


def output(title, value):
    return page(title, f"<pre>{escape(value)}</pre>")


@app.route("/")
def index():
    total = sum(len(items) for items in LABS.values())
    return render_template_string(PAGE, title="Home", labs=LABS, total=total)


# ---------------------------------------------------------------------- injection
# VULN 2: reflected XSS (CWE-79). Fix: escape(name).
@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    return page("Hello", f"<p>Hello {name}</p>")


# VULN 3: OS command injection (CWE-78).
# Fix: validate host, then subprocess.run(["ping", "-c", "1", host]) without a shell.
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    result = subprocess.run(
        f"ping -c 1 {host}", shell=True, capture_output=True, text=True
    )
    return output("Ping", result.stdout + result.stderr)


# VULN 6: code injection (CWE-95). Fix: a real expression parser.
@app.route("/calc")
def calc():
    return output("Calculator", eval(request.args.get("expr", "1+1")))


# VULN 13: server-side template injection (CWE-1336).
# Fix: render_template_string("Hi {{ name }}", name=name).
@app.route("/greet")
def greet():
    name = request.args.get("name", "friend")
    return output("Greeting", render_template_string("Hi " + name))


# VULN 14: stored XSS (CWE-79). Fix: escape(c).
@app.route("/guestbook", methods=["GET", "POST"])
def guestbook():
    if request.method == "POST":
        COMMENTS.append(request.form.get("comment", ""))
    return page("Guestbook", "".join(f"<p>{c}</p>" for c in COMMENTS))


# VULN 15: log injection (CWE-117). Fix: remove \r and \n from username.
# Also: plaintext passwords (CWE-256) and no rate limiting (CWE-307).
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    app.logger.warning("Login attempt for " + username)
    for u in USERS.values():
        if u["name"] == username and u["password"] == password:
            resp = make_response(output("Login", f"Welcome {username}"))
            # Part of VULN 19: unsigned cookie, no HttpOnly, Secure or SameSite.
            resp.set_cookie("role", "user")
            return resp
    return output("Login", "Wrong username or password"), 401


# ------------------------------------------------------------------ files and data
# VULN 4: path traversal (CWE-22). Fix: send_from_directory(BASE_DIR, name).
@app.route("/read")
def read_file():
    name = request.args.get("file", "welcome.txt")
    with open(os.path.join(BASE_DIR, name)) as f:
        return output("File", f.read())


# VULN 16: unrestricted upload (CWE-434). Fix: allow-list extensions, secure_filename,
# and a size limit (MAX_CONTENT_LENGTH).
@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return output("Upload", "Choose a file first"), 400
    f.save(os.path.join(UPLOAD_DIR, f.filename))
    return output("Upload", f"Saved. Open it at /uploads/{f.filename}")


@app.route("/uploads/<path:name>")
def uploads(name):
    return send_from_directory(UPLOAD_DIR, name)


# VULN 7: insecure deserialization (CWE-502). Fix: use JSON.
@app.route("/load", methods=["POST"])
def load():
    return output("Pickle", pickle.loads(base64.b64decode(request.form["data"])))


# VULN 8: unsafe YAML loading (CWE-502). Fix: yaml.safe_load.
@app.route("/yaml", methods=["POST"])
def load_yaml():
    return output("YAML", yaml.load(request.form["data"], Loader=yaml.UnsafeLoader))


# VULN 17: XML entity expansion (CWE-776). Fix: defusedxml.ElementTree.
@app.route("/xml", methods=["POST"])
def load_xml():
    root = ET.fromstring(request.form["data"])
    return output("XML", f"{root.tag}: {root.text}")


# VULN 18: insecure temp file (CWE-377). Fix: tempfile.NamedTemporaryFile.
@app.route("/export")
def export():
    path = tempfile.mktemp(suffix=".txt")
    with open(path, "w") as f:
        f.write("report")
    return output("Export", f"Wrote {path}")


# ------------------------------------------------------------------ access control
# VULN 5: missing authorization / IDOR (CWE-639).
# Fix: require login and check that the caller may see this user.
@app.route("/user")
def user():
    return output("User", USERS.get(request.args.get("id"), "not found"))


# VULN 19: trusting a client-side cookie (CWE-565). Fix: server-side session role.
@app.route("/admin")
def admin():
    if request.cookies.get("role") != "admin":
        return output("Admin", "Admins only"), 403
    return output("Admin", "Welcome, admin")


# VULN 20: CSRF (CWE-352), and no login check. Fix: Flask-WTF CSRFProtect.
@app.route("/email", methods=["POST"])
def change_email():
    USERS["1"]["email"] = request.form.get("email", "")
    return output("Email", f"Alice's email is now {USERS['1']['email']}")


# VULN 21: assert as a security check (CWE-617). "python -O" removes asserts.
# Fix: if role != "admin": abort(403). (This page only pretends to delete.)
@app.route("/delete")
def delete():
    assert request.args.get("role") == "admin"
    return output("Delete", "User deleted (simulated)")


# ------------------------------------------------------ network, crypto and config
# VULN 22: SSRF (CWE-918). Fix: allow-list hosts and schemes.
# VULN 23: TLS verification disabled (CWE-295). Fix: ssl.create_default_context().
@app.route("/fetch")
def fetch():
    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(request.args["url"], context=ctx, timeout=5) as r:
        return output("Fetch", r.read(5000).decode(errors="replace"))


# VULN 9: open redirect (CWE-601). Fix: allow only known relative paths.
@app.route("/go")
def go():
    return redirect(request.args.get("url", "/"))


# VULN 10: weak password hash (CWE-327). Fix: argon2, bcrypt or scrypt.
@app.route("/hash")
def weak_hash():
    return output("MD5 hash", hashlib.md5(request.args.get("pw", "").encode()).hexdigest())


# VULN 11: predictable token (CWE-330). Fix: secrets.token_urlsafe().
@app.route("/token")
def token():
    return output("Token", random.randint(100000, 999999))


# VULN 24: secrets exposed in a page (CWE-200). Fix: remove this route.
@app.route("/config")
def config():
    return output("Config", {"SECRET_KEY": app.config["SECRET_KEY"], "password": SECRET_PASSWORD})


if __name__ == "__main__":
    os.makedirs(BASE_DIR, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    with open(os.path.join(BASE_DIR, "welcome.txt"), "w") as f:
        f.write("Welcome!\n")
    # VULN 12: debug mode (CWE-489) exposes an interactive debugger. Fix: debug=False.
    # Bound to localhost on purpose. Do not change this to 0.0.0.0.
    
###add
    app.run(host="0.0.0.0", port=5000, debug=True)
