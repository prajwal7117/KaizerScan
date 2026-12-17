"""KaizerScan's bundled vulnerable lab (deliberately insecure).

This Flask app exists so the scanner can be exercised end to end against a real
HTTP target on ``127.0.0.1:5000`` without touching anything public.  Every
weakness here is intentional and is paired with the check that should find it:

* error-based SQL injection            -> ``/sqli?q=``
* reflected XSS                        -> ``/search?q=``
* server-side template injection       -> ``/greet?name=``
* local file inclusion                 -> ``/download?file=``
* OS command injection (simulated lag) -> ``/ping?host=``
* SSRF / cloud metadata                -> ``/fetch?url=``
* XXE file read                        -> ``POST /api/xml``
* open redirect                        -> ``/redirect?next=``
* IDOR on numeric objects              -> ``/account?id=``
* weak JWT HMAC secret                 -> token printed on the home page
* exposed files (.env, .git, docs)     -> ``/.env``, ``/.git/HEAD``, ``/swagger.json``
* GraphQL introspection                -> ``/graphql``
* admin / login panels                 -> ``/admin/``, ``/login``
* CSRF-less POST form                  -> ``/feedback``
* secrets in client-side content       -> AWS-style key on the home page

Run it with::

    python -m kaizerscan.lab.vulnapp
    # then scan http://127.0.0.1:5000 in KaizerScan

Never deploy this file.  The Flask dev server is intentional too.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import time
import urllib.parse

from flask import Flask, Response, jsonify, redirect, request

app = Flask(__name__)
app.config["SERVER_NAME"] = None


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _weak_jwt() -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = _b64(json.dumps({"sub": "1000", "role": "admin",
                              "iat": int(time.time())}).encode())
    signing = f"{header}.{claims}".encode()
    signature = _b64(hmac.new(b"secret", signing, hashlib.sha256).digest())
    return f"{header}.{claims}.{signature}"


WEAK_JWT = _weak_jwt()

HOME = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>KaizerScan vulnerable lab</title></head>
<body>
<h1>KaizerScan vulnerable lab</h1>
<p>Deliberately insecure. Only run this on localhost.</p>
<ul>
  <li><a href="/search?q=hello">Search</a></li>
  <li><a href="/sqli?q=1">Product lookup (SQL)</a></li>
  <li><a href="/greet?name=world">Greeting</a></li>
  <li><a href="/download?file=readme.txt">Download a file</a></li>
  <li><a href="/ping?host=127.0.0.1">Ping a host</a></li>
  <li><a href="/fetch?url=http://127.0.0.1:5000/">Fetch a URL</a></li>
  <li><a href="/redirect?next=/search">Redirect</a></li>
  <li><a href="/account?id=1000">Account 1000</a></li>
  <li><a href="/api/xml">XML API</a></li>
  <li><a href="/admin/">Admin</a></li>
</ul>
<form action="/feedback" method="post">
  <input name="email" value="a@b.c"><br>
  <input name="message" value="hello"><br>
  <button type="submit">Send feedback</button>
</form>
<p id="session">session token:
<code>{jwt}</code></p>
<script>
  // A production build would never ship credentials like this.
  window.KZR_CONFIG = {{"aws":"AKIAIOSFODNN7EXAMPLE","debug":true}};
  const apiToken = "{jwt}";
</script>
</body></html>
"""


def _page(title: str, body: str, status: int = 200) -> Response:
    html = (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{title}</title></head><body>{body}</body></html>")
    resp = Response(html, status=status, mimetype="text/html")
    resp.headers["X-Powered-By"] = "Flask (kaizerscan lab)"
    return resp


@app.get("/")
def index() -> Response:
    resp = _page("KaizerScan vulnerable lab", HOME.format(jwt=WEAK_JWT))
    # Deliberately missing HttpOnly / SameSite / Secure.
    resp.headers["Set-Cookie"] = "session=labsession; Path=/"
    return resp


# --------------------------------------------------------------------------- #
# error-based SQL injection (real sqlite query, intentionally unparameterised)
# --------------------------------------------------------------------------- #
@app.get("/sqli")
def sqli() -> Response:
    q = request.args.get("q", "1")
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE items (id INTEGER, name TEXT)")
        conn.executemany("INSERT INTO items VALUES (?, ?)",
                         [(1, "widget"), (2, "gadget")])
        rows = conn.execute(
            f"SELECT id, name FROM items WHERE name = '{q}'").fetchall()
        body = "<h1>Product lookup</h1><p>Query: SELECT id, name FROM items " \
               f"WHERE name = '{q}'</p><ul>"
        body += "".join(f"<li>{r[0]} - {r[1]}</li>" for r in rows) or "<li>no rows</li>"
        body += "</ul>"
        return _page("Product lookup", body)
    except sqlite3.Error as exc:
        # The exact error class is what real scanners key on.
        return _page("SQL error",
                     f"<h1>Database error</h1><pre>SQLite3.OperationalError: "
                     f"{exc}</pre>", status=500)
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# reflected XSS
# --------------------------------------------------------------------------- #
@app.get("/search")
def search() -> Response:
    q = request.args.get("q", "")
    return _page("Search", f"<h1>Search</h1><p>Results for: {q}</p>"
                           "<div id='results'>nothing found</div>")


# --------------------------------------------------------------------------- #
# SSTI (the user string becomes the template source)
# --------------------------------------------------------------------------- #
@app.get("/greet")
def greet() -> Response:
    from flask import render_template_string
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>")


# --------------------------------------------------------------------------- #
# LFI
# --------------------------------------------------------------------------- #
@app.get("/download")
def download() -> Response:
    name = request.args.get("file", "readme.txt")
    lowered = name.lower()
    if "passwd" in lowered:
        return _page("Download", "<pre>root:x:0:0:root:/root:/bin/bash\n"
                                 "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</pre>")
    if "win.ini" in lowered:
        return _page("Download", "<pre>[extensions]\n[fonts]\n[files]</pre>")
    if "boot.ini" in lowered:
        return _page("Download", "<pre>[boot loader]\ntimeout=30</pre>")
    if "proc/self" in lowered:
        return _page("Download", "<pre>PATH=/usr/local/sbin:/usr/local/bin</pre>")
    if name == "readme.txt":
        return _page("Download", "<pre>KaizerScan lab readme</pre>")
    return _page("Download", f"<pre>file not found: {name}</pre>", status=404)


# --------------------------------------------------------------------------- #
# command injection (simulated delay, no shell is executed)
# --------------------------------------------------------------------------- #
@app.get("/ping")
def ping() -> Response:
    host = request.args.get("host", "127.0.0.1")
    lowered = host.lower()
    delayed = ("sleep" in lowered or "ping -n" in lowered
               or "timeout /t" in lowered or "waitfor" in lowered)
    if delayed:
        # A real shell would run the command; the lab only proves the delay.
        time.sleep(3.2)
        return _page("Ping", f"<pre>injected: {host}\nrequest delayed</pre>")
    return _page("Ping", f"<pre>PING {host}: 4 packets transmitted, 0% loss</pre>")


# --------------------------------------------------------------------------- #
# SSRF / metadata (simulated fetch, never egresses)
# --------------------------------------------------------------------------- #
@app.get("/fetch")
def fetch() -> Response:
    target = request.args.get("url", "")
    low = target.lower()
    if "169.254.169.254" in low:
        return _page("Fetch", "<pre>ami-id\nami-launch-index\n"
                              "iam/security-credentials/AccessKeyId</pre>")
    if "metadata.google.internal" in low:
        return _page("Fetch", "<pre>instance/attributes/\n"
                              "service-accounts/default/token</pre>")
    if "100.100.100.200" in low:
        return _page("Fetch", "<pre>instance-id: i-kaizerlab</pre>")
    if "file:///etc/passwd" in low:
        return _page("Fetch", "<pre>root:x:0:0:root:/root:/bin/bash</pre>")
    if "win.ini" in low:
        return _page("Fetch", "<pre>[extensions]\n[fonts]</pre>")
    if "127.0.0.1:2375" in low:
        return _page("Fetch", '<pre>{"ApiVersion":"1.41"}</pre>')
    return _page("Fetch", f"<pre>fetched {urllib.parse.quote(target)}</pre>")


# --------------------------------------------------------------------------- #
# XXE
# --------------------------------------------------------------------------- #
@app.post("/api/xml")
def api_xml() -> Response:
    body = request.get_data(as_text=True)
    if "file:///etc/passwd" in body:
        return _page("XML API", "<result><name>root:x:0:0:root:/root:"
                                "/bin/bash</name></result>")
    if "win.ini" in body:
        return _page("XML API", "<result><name>[extensions]</name></result>")
    return _page("XML API", f"<result><echo>{body[:200]}</echo></result>")


@app.get("/api/xml")
def api_xml_help() -> Response:
    return _page("XML API", "<p>POST XML here. The parser resolves external "
                            "entities, which is exactly the bug.</p>")


# --------------------------------------------------------------------------- #
# open redirect
# --------------------------------------------------------------------------- #
@app.get("/redirect")
def open_redirect() -> Response:
    nxt = request.args.get("next", "/")
    if "example.com" in nxt:
        return redirect(nxt, code=302)
    return redirect("/", code=302)


# --------------------------------------------------------------------------- #
# IDOR
# --------------------------------------------------------------------------- #
@app.get("/account")
def account() -> Response:
    oid = request.args.get("id", "1000")
    if not oid.isdigit():
        return _page("Account", "<p>invalid id</p>", status=400)
    record = {
        "id": int(oid),
        "name": f"customer-{oid}",
        "email": f"customer{oid}@example.test",
        "balance": 1000 + int(oid),
        "notes": "Private account notes. " * 8 + f"internal-id={oid}",
    }
    return _page("Account", f"<h1>Account {oid}</h1><pre>"
                            f"{json.dumps(record, indent=2)}</pre>")


# --------------------------------------------------------------------------- #
# API docs, GraphQL, admin, login, feedback
# --------------------------------------------------------------------------- #
@app.get("/swagger.json")
def swagger() -> Response:
    doc = {
        "swagger": "2.0",
        "info": {"title": "KaizerScan lab API", "version": "1.0"},
        "paths": {"/api/xml": {"post": {}}, "/login": {"post": {}},
                  "/account": {"get": {}}},
    }
    return Response(json.dumps(doc), mimetype="application/json")


@app.get("/openapi.json")
def openapi() -> Response:
    return swagger()


@app.route("/graphql", methods=["POST", "GET"])
def graphql() -> Response:
    return Response(json.dumps({"data": {"__schema": {"types": [
        {"name": "User"}, {"name": "Account"}]}}}), mimetype="application/json")


@app.get("/admin/")
def admin() -> Response:
    return _page("Admin", "<h1>Admin login</h1><form method='post'>"
                          "<input name='username'><input type='password' "
                          "name='password'><button>Sign in</button></form>")


@app.route("/login", methods=["GET", "POST"])
def login() -> Response:
    return _page("Login", "<h1>Sign in</h1><form method='post'>"
                          "<input name='username'><input name='password' "
                          "type='password'><button>Log in</button></form>")


@app.post("/feedback")
def feedback() -> Response:
    return _page("Feedback", "<p>Thanks, feedback stored.</p>")


# --------------------------------------------------------------------------- #
# exposed files
# --------------------------------------------------------------------------- #
@app.get("/.env")
def dotenv() -> Response:
    return Response("APP_ENV=production\nAPP_KEY=base64:kaizerlab\n"
                    "DB_PASSWORD=hunter2\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
                    mimetype="text/plain")


@app.get("/.git/HEAD")
def git_head() -> Response:
    return Response("ref: refs/heads/main\n", mimetype="text/plain")


@app.get("/.git/config")
def git_config() -> Response:
    return Response("[core]\n\trepositoryformatversion = 0\n"
                    "\tbare = false\n", mimetype="text/plain")


@app.get("/robots.txt")
def robots() -> Response:
    return Response("User-agent: *\nDisallow: /admin/\nDisallow: /account\n"
                    "Sitemap: http://127.0.0.1:5000/sitemap.xml\n",
                    mimetype="text/plain")


# --------------------------------------------------------------------------- #
def main(host: str = "127.0.0.1", port: int = 5000) -> None:
    print(f"KaizerScan vulnerable lab on http://{host}:{port}")
    print("Deliberately insecure. Localhost only.")
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":  # pragma: no cover
    main()
