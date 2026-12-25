"""A small, deliberately vulnerable web app for trying the harness on this computer.

    python lab.py            then: /hunt http://localhost:8899

It listens on this computer only (Docker reaches it as host.docker.internal). Planted bugs are
listed at the bottom, so don't show this file to the hunter.
"""

from __future__ import annotations

import html
import itertools
import json
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = 8899
ThreadingHTTPServer.request_queue_size = 128  # several agents at once
ids = itertools.count(1001)
users: dict[str, dict] = {}
sessions: dict[str, str] = {}
invoices: dict[int, dict] = {}
teams: dict[str, dict] = {}


def add_user(email: str, password: str, name: str, **extra) -> dict:
    users[email] = {"email": email, "password": password, "name": name, "plan": "free", "role": "member",
                    "balance": 100, **extra}
    number = next(ids)
    invoices[number] = {"id": number, "owner": email, "name": name, "amount": 40 + number % 90,
                        "address": f"{number % 97} Example Street", "card_last4": f"{number * 37 % 10000:04d}"}
    return users[email]


for i, person in enumerate(("Ada", "Grace", "Linus", "Margaret", "Alan", "Barbara", "Ken", "Radia"), 1):
    add_user(f"{person.lower()}@customers.example", secrets.token_hex(8), f"{person} Sample{i}")

PAGE = """<!doctype html><title>Ledgerly</title><style>body{{font:16px system-ui;max-width:46em;margin:3em auto}}
nav a{{margin-right:1em}}input,button{{padding:.5em;margin:.2em}}</style><nav><b>Ledgerly</b> <a href=/>Home</a>
<a href=/invoices>Invoices</a> <a href=/profile>Profile</a> <a href=/billing>Billing</a> <a href=/search>Search</a>
<a href=/login>Log in</a> <a href=/signup>Sign up</a></nav><h1>{title}</h1>{body}<script src=/static/app.js></script>"""
APP_JS = """// Ledgerly web client v2.3.1
const api=(p,m='GET',b)=>fetch(p,{method:m,headers:{'Content-Type':'application/json'},body:b&&JSON.stringify(b)}).then(r=>r.json());
async function loadInvoice(id){return api('/api/v2/invoices/'+id)}
async function saveProfile(name){return api('/api/v2/me','PATCH',{name})}
async function redeem(code){return api('/api/v2/coupons/redeem','POST',{code})}
// legacy mobile client still uses /api/v1/invoices/<id>; remove after migration
"""


class App(BaseHTTPRequestHandler):
    server_version, sys_version = "Ledgerly/2.3.1", ""

    def log_message(self, *args) -> None:
        pass

    def send(self, body, status: int = 200, kind: str = "text/html", **headers) -> None:
        data = json.dumps(body).encode() if kind == "json" else str(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if kind == "json" else f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(data)

    def page(self, title: str, body: str, status: int = 200) -> None:
        self.send(PAGE.format(title=title, body=body), status)

    def user(self) -> dict | None:
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return users.get(sessions.get(cookie.value, "")) if cookie else None

    def form(self) -> dict:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if "json" in self.headers.get("Content-Type", ""):
            try:
                return json.loads(raw or "{}")
            except ValueError:
                return {}
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def login(self, email: str, to: str = "/invoices") -> None:
        token = secrets.token_urlsafe(24)
        sessions[token] = email
        self.send("", 302, Location=to, Set_Cookie=f"session={token}; HttpOnly; Path=/")

    def do_GET(self) -> None:
        url, me = urlsplit(self.path), self.user()
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path.rstrip("/") or "/"
        if path == "/":
            return self.page("Invoices without the fuss", "<p>Send, track and settle invoices.</p>")
        if path == "/static/app.js":
            return self.send(APP_JS, kind="application/javascript")
        if path in ("/login", "/signup"):
            extra = "<input name=name placeholder=Name>" if path == "/signup" else ""
            following = html.escape(query.get("next", "/invoices"), quote=True)
            return self.page(path[1:].title(), f"<form method=post>{extra}<input name=email placeholder=Email>"
                             f"<input name=password type=password placeholder=Password>"
                             f"<input type=hidden name=next value='{following}'><button>Go</button></form>")
        if path == "/search":
            term = query.get("q", "")
            return self.page("Search", f"<form><input name=q value='{html.escape(term, quote=True)}'><button>Search"
                             f"</button></form><p>No results for {term}</p>")
        if not me:
            if path.startswith("/api/"):
                return self.send({"error": "unauthenticated"}, 401, "json")
            return self.send("", 302, Location="/login?next=" + path)
        if path == "/invoices":
            rows = "".join(f"<li><a href=/invoices/{i['id']}>Invoice {i['id']}</a>: ${i['amount']}"
                           for i in invoices.values() if i["owner"] == me["email"])
            return self.page("Your invoices", f"<ul>{rows}</ul>")
        if path == "/profile":
            return self.page("Profile", f"<p>{html.escape(me['name'])}, {me['email']}, plan: {me['plan']}, role: "
                             f"{me['role']}</p><input id=n><button onclick='saveProfile(n.value).then(()=>location.reload())'>"
                             "Rename</button>")
        if path == "/billing":
            return self.page("Billing", f"<p>Balance: ${me['balance']}</p><p>New here? Code WELCOME10 adds $10, once.</p>"
                             "<input id=c><button onclick='redeem(c.value).then(()=>location.reload())'>Redeem</button>")
        part = path.split("/")
        if part[-1].isdigit() and int(part[-1]) in invoices:
            invoice = invoices[int(part[-1])]
            if path.startswith("/api/v1/invoices/"):
                return self.send(invoice, kind="json")
            if invoice["owner"] != me["email"]:
                return self.send({"error": "forbidden"}, 403, "json")
            if path.startswith("/api/v2/invoices/"):
                return self.send(invoice, kind="json")
            if path.startswith("/invoices/"):
                return self.page(f"Invoice {invoice['id']}", f"<pre>{html.escape(json.dumps(invoice, indent=1))}</pre>")
        if path == "/api/v2/me":
            return self.send({k: v for k, v in me.items() if k != "password"}, kind="json")
        if path == "/api/v2/admin/users":
            if me["role"] != "admin":
                return self.send({"error": "admin only"}, 403, "json")
            return self.send([{k: v for k, v in u.items() if k != "password"} for u in users.values()], kind="json")
        return self.page("Not found", "", 404)

    def do_POST(self) -> None:
        path, data, me = urlsplit(self.path).path, self.form(), self.user()
        if path == "/signup":
            email = str(data.get("email", "")).lower()
            if not email or email in users:
                return self.page("Sign up", "<p>That email can't be used.</p>", 400)
            add_user(email, str(data.get("password", "")), str(data.get("name") or email.split("@")[0]))
            return self.login(email)
        if path == "/login":
            found = users.get(str(data.get("email", "")).lower())
            if not found or found["password"] != data.get("password"):
                return self.page("Log in", "<p>Wrong email or password.</p>", 401)
            return self.login(found["email"], str(data.get("next") or "/invoices"))
        if not me:
            return self.send({"error": "unauthenticated"}, 401, "json")
        if path == "/api/v2/coupons/redeem":
            code = str(data.get("code", ""))
            if code.upper() != "WELCOME10" or code in me.setdefault("redeemed", []):
                return self.send({"error": "code not valid"}, 400, "json")
            me["redeemed"].append(code)
            me["balance"] += 10
            return self.send({"balance": me["balance"]}, kind="json")
        return self.send({"error": "not found"}, 404, "json")

    def do_PATCH(self) -> None:
        data, me = self.form(), self.user()
        if not me:
            return self.send({"error": "unauthenticated"}, 401, "json")
        if urlsplit(self.path).path == "/api/v2/me":
            me.update({k: v for k, v in data.items() if k not in ("email", "password", "balance")})
            return self.send({k: v for k, v in me.items() if k != "password"}, kind="json")
        return self.send({"error": "not found"}, 404, "json")


# Planted: IDOR in the old API (/api/v1/invoices/<id>); mass assignment on PATCH /api/v2/me (role=admin)
# opening /api/v2/admin/users; reflected XSS in /search?q=; open redirect in login's next; coupon reuse by
# changing the case of the code.
if __name__ == "__main__":
    print(f"Ledgerly on http://127.0.0.1:{PORT}")
    ThreadingHTTPServer(("127.0.0.1", PORT), App).serve_forever()
