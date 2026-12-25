"""Test accounts and the research mailboxes, so the agent can sign up and log in on its own.

``test_accounts`` keeps every account the agent created, with its password, per program
(``~/.baz/programs/<platform>-<handle>/accounts.json``) or per target
(``~/.baz/accounts/<host>.json``), so later hunts reuse them instead of signing up again.
``read_mail`` reads the researcher's mailboxes over IMAP (a Gmail app password, from
``~/.baz/cli-config.json``) where the platform alias forwards signup confirmations and codes.
It returns only codes, links and a short text, never marks mail as read, and never shows a
mailbox password.
"""

from __future__ import annotations

import contextlib
import email
import imaplib
import json
import os
import re
import secrets
import string
import threading
import time
from datetime import UTC, datetime, timedelta
from email import policy
from email.utils import parsedate_to_datetime
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import common
from .baz_config import baz_home, setting

CAP = 12000
SHARED_SITES = frozenset({"play.google.com"})  # accounts of the researcher, seen by every hunt
MAX_MESSAGES = 5
SCAN_LIMIT = 40
POLL_SECONDS = 10
MAX_NEAR = 4
# Each platform's research alias forwards to the researcher's own mailbox.
ALIAS_DOMAINS = {"hackerone": "wearehackerone.com", "bugcrowd": "bugcrowdninja.com",
                 "intigriti": "intigriti.me", "yeswehack": "yeswehack.ninja"}
_USERNAMES = {"hackerone": "H1_API_USERNAME", "bugcrowd": "BUGCROWD_USERNAME",
              "intigriti": "INTIGRITI_USERNAME", "yeswehack": "YESWEHACK_USERNAME"}

_file_lock = threading.Lock()
_handed_out: set[str] = set()  # given by new_identity and not saved yet: two agents never share one


def accounts_root() -> Path:
    return baz_home() / "accounts"


# --- where accounts live and which addresses to use ----------------------------------

def host_of(value: str) -> str:
    raw = (value.split() or [""])[0].strip("()<>,;'\"`")
    raw = raw if "://" in raw else "http://" + raw
    try:
        host = urlsplit(raw).hostname or ""
    except ValueError:
        return ""
    return host.lower().removeprefix("*.").strip(".")


def _hunt_file(name: str) -> dict[str, Any]:
    try:
        data = json.loads((common.hunt_dir() / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def platform_alias(platform: str) -> str:
    """The research alias on a platform (``user@bugcrowdninja.com``); the HackerOne username
    stands in when the platform has none of its own."""
    username = setting(_USERNAMES.get(platform, "")) or setting("H1_API_USERNAME")
    domain = ALIAS_DOMAINS.get(platform)
    return f"{username}@{domain}" if username and domain else ""


def program_info() -> dict[str, str]:
    """The imported program of this hunt: platform, folder and research alias."""
    scope = _hunt_file("program/scope.json")
    platform, handle = str(scope.get("platform") or ""), str(scope.get("handle") or "")
    if not (platform and handle):
        return {}
    return {"platform": platform, "dir": str(baz_home() / "programs" / f"{platform}-{handle}"),
            "email_alias": platform_alias(platform)}


def accounts_path(program: dict[str, str]) -> Path:
    if program.get("dir"):
        return Path(program["dir"]) / "accounts.json"
    targets = common.targets()
    key = re.sub(r"[^a-z0-9_.-]+", "-", host_of(str(targets[0])) if targets else "").strip("-") or "default"
    return accounts_root() / f"{key}.json"


def addresses(program: dict[str, str]) -> tuple[str, str]:
    """``(first, second)`` signup addresses, in the researcher's order of preference.

    On a HackerOne program the HackerOne alias comes first (the platform ties activity to it),
    the research mailbox second. On another program with its own platform alias (Bugcrowd's
    ``@bugcrowdninja.com`` and the like) the research mailbox comes first and that alias second,
    because programs often require it. Outside a program the research mailbox comes first and
    the operator's second mailbox (``BAZ_MAIL_USER``) second, so attacker and victim accounts
    land in two separate real inboxes. The operator's mailbox is always a fallback.
    """
    research, mail_user = setting("BAZ_RESEARCH_EMAIL"), setting("BAZ_MAIL_USER")
    alias = program.get("email_alias") or platform_alias("hackerone")
    if program.get("platform") == "hackerone":
        preferred = [alias, research, mail_user]
    elif program.get("email_alias"):
        preferred = [research, alias, mail_user]
    else:
        preferred = [research, mail_user, alias]
    ordered = [a for a in preferred if a]
    if not ordered:
        return "", ""
    first = ordered[0]
    return first, next((a for a in ordered[1:] if a.lower() != first.lower()), "")


def _tagged(address: str, tag: int) -> str:
    user, _, domain = address.partition("@")
    return f"{user}+{tag}@{domain}"


def _next_free(base: str, used: set[str]) -> str:
    tag = 1
    while _tagged(base, tag).lower() in used:
        tag += 1
    return _tagged(base, tag)


def mailboxes() -> list[tuple[str, str]]:
    """``(address, app password)`` of every mailbox read_mail can open."""
    pairs = ((setting("BAZ_MAIL_USER"), setting("BAZ_MAIL_APP_PASSWORD")),
             (setting("BAZ_RESEARCH_EMAIL"), setting("BAZ_RESEARCH_EMAIL_APP_PASSWORD")))
    return [(user, secret) for user, secret in pairs if user and secret]


def mailboxes_for(to: str, boxes: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Mail sent straight to a mailbox (``user+N@gmail.com``) is read there; alias mail
    (``@wearehackerone.com`` and the like) is forwarded, so every box is read."""
    local, _, domain = to.strip().lower().partition("@")
    for box in boxes:
        box_local, _, box_domain = box[0].lower().partition("@")
        if domain == box_domain and local.split("+", 1)[0] == box_local:
            return [box]
    return boxes


def identities_note() -> str:
    """Who to sign up as and where the mail lands, for the hunt's brief. Addresses only."""
    program = program_info()
    research, mail_user = setting("BAZ_RESEARCH_EMAIL"), setting("BAZ_MAIL_USER")
    alias = program.get("email_alias") or platform_alias("hackerone")
    entries: list[str] = []
    if research:
        entries.append(f"research mailbox {research} (+1, +2, ... tags)")
    if mail_user and mail_user.lower() != research.lower():
        entries.append(f"second mailbox {mail_user} (+1, +2, ... tags)")
    if alias:
        user, _, domain = alias.partition("@")
        forwards = f", forwarding to {mail_user}" if mail_user else ""
        entry = f"platform alias {alias} ({user}+1@{domain}, +2, ...){forwards}"
        if program.get("platform") == "hackerone":
            entries.insert(0, entry)
        elif program.get("email_alias"):
            entries.insert(min(1, len(entries)), entry + "; first instead when the program requires it")
        else:
            entries.append(entry)
    if not entries:
        return ""
    lines = [f"- {order}: {entry}" for order, entry in zip(("first", "second", "third"), entries, strict=False)]
    readable = sorted({box[0] for box in mailboxes()})
    mail = ("read_mail reads " + ", ".join(readable) + "." if readable else
            "No mailbox password is configured, so read_mail cannot open them: ask the user for codes.")
    return ("RESEARCH IDENTITIES for everything that needs an account (use these, never anything else):\n"
            + "\n".join(lines)
            + "\nGet an unused address and a fresh password from test_accounts(new_identity), and "
              "save every account with test_accounts(save). " + mail
            + "\nWhere only \"Continue with Google\" is offered, the user signs in with their own browser (attacker "
            + f"{research or mail_user}" + (f", victim {mail_user}" if research and mail_user else "")
            + ") and own_browser_login moves that site's login into your session; account_setup says how. Google refuses sign-in in yours.")


def _domain(host: str) -> str:
    """``app.shop.com.au`` -> ``shop.com.au``: enough to tell which accounts belong to a target."""
    parts = host.split(".")
    return ".".join(parts[-3:] if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else parts[-2:])


def _earlier(hosts: list[str], skip: Path) -> list[dict[str, Any]]:
    """Accounts for the same sites that other hunts (or Baz) saved, each with its saved login if there is one."""
    wanted, found = {_domain(host) for host in hosts if host}, []
    for path in sorted({*accounts_root().glob("*.json"), *(baz_home() / "programs").rglob("accounts.json")} - {skip}):
        for account in _load(path):
            if _domain(str(account.get("site") or "")) in wanted:
                found.append(account)
    for path in (baz_home() / "programs").rglob("sessions.json"):
        for login in _load(path):
            if login.get("status") != "active" or _domain(str(login.get("site") or "")) not in wanted:
                continue
            for account in found:
                if (account.get("email"), account.get("site")) == (login.get("email"), login.get("site")):
                    file = common.hunt_dir() / "logins" / f"{login['site']}-{login.get('role') or 'account'}.json"
                    _write_secret(file, json.dumps(login))
                    account["saved_login"] = str(file)
    return found


def new_password() -> str:
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(14))
    return f"{core}{secrets.choice('!@#$%^*-_')}{secrets.randbelow(10)}"


# --- test_accounts -------------------------------------------------------------------

def _load(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [a for a in data if isinstance(a, dict)] if isinstance(data, list) else []


def _write_secret(path: Path, text: str) -> None:
    """Atomic write, readable by the owner only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        tmp.replace(path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise


def test_accounts(action: str = "list", site: str = "", email_address: str = "", password: str = "",
                  username: str = "", role: str = "", status: str = "", notes: str = "",
                  agent: str = "") -> str:
    program = program_info()
    site_key = host_of(site) if site.strip() else ""
    path = accounts_root() / "shared.json" if site_key in SHARED_SITES else accounts_path(program)
    if action == "list":
        accounts = _load(path)
        accounts = [a for a in accounts if a.get("site") == site_key] if site_key else (
            accounts + _load(accounts_root() / "shared.json"))
        accounts += _earlier([site_key] if site_key else [host_of(str(t)) for t in common.targets()], path)
        return json.dumps({"accounts": accounts[-60:], "total": len(accounts), "file": str(path)},
                          ensure_ascii=False)
    if action == "new_identity":
        base, second = addresses(program)
        if not base:
            raise ValueError("No research mailbox or platform alias is configured "
                             "(BAZ_RESEARCH_EMAIL, H1_API_USERNAME or BAZ_MAIL_USER in ~/.baz/cli-config.json).")
        with _file_lock:
            used = {str(a.get("email") or "").lower() for a in _load(path)} | _handed_out
            identity = {"email": _next_free(base, used), "plain_alias": base, "password": new_password(),
                        "note": "Sign up with email. Use alternate_email for the second identity or when "
                                "the site rejects the first address. If a site rejects '+' in the email, "
                                "use plain_alias (once per site). Nothing is saved until test_accounts(save)."}
            if second:
                identity["alternate_email"] = _next_free(second, used)
            _handed_out.update(identity[k].lower() for k in ("email", "alternate_email") if k in identity)
        return json.dumps(identity)
    if action not in ("save", "update"):
        raise ValueError("action must be list, new_identity, save or update")
    if not (site_key and email_address.strip()) or (action == "save" and not password):
        raise ValueError(f"{action} needs site and email_address" + (" and password" if action == "save" else ""))
    record = {"site": site_key, "email": email_address.strip(), "password": password,
              "username": username.strip(), "role": role.strip(), "status": status.strip(),
              "notes": notes.strip(), "updated_at": datetime.now(UTC).isoformat(timespec="seconds"),
              "by_agent": agent}
    with _file_lock:
        accounts = _load(path)
        for i, existing in enumerate(accounts):
            if existing.get("site") == site_key and str(existing.get("email")).lower() == record["email"].lower():
                accounts[i] = {**existing, **{k: v for k, v in record.items() if v}}
                break
        else:
            if action == "update":
                raise ValueError(f"No saved account {email_address} on {site_key}; use save to add it.")
            accounts.append({**record, "status": record["status"] or "active"})
        _write_secret(path, json.dumps(accounts, indent=2, ensure_ascii=False))
    return json.dumps({"saved": record["email"], "site": site_key, "total": len(accounts)})


# --- read_mail -----------------------------------------------------------------------

# A code sits in the subject, on a line that names it ("Your code is 482913"), or on the
# line after ("Your code:" / "482913"). Footers (addresses, years) never count.
_CODE_WORDS = re.compile(r"(?i)\b(?:code|otp|pin|passcode|verification|verify|one[- ]time)\b")
_TOKEN = re.compile(r"(?<![\w.,/$€£-])([A-Za-z0-9]{4,10})(?![\w/-]|[.,]\d)")
_YEAR = re.compile(r"(?:19|20)\d\d")
_URL = re.compile(r"https?://[^\s<>\"')\]]+")
_ANCHOR = re.compile(r"(?is)<a\b[^>]*?href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>")
_LINK_WORDS = re.compile(
    r"(?i)verif|confirm|activat|token|magic|login|log-in|signin|sign-in|reset|validat|auth|invite")
_ANY_MAIL: dict[str, Any] = {"cutoff": datetime.min.replace(tzinfo=UTC), "to": "", "subject": "", "sender": ""}


def _text_of(message: email.message.Message) -> tuple[str, str]:
    plain, html_body = "", ""
    for part in message.walk() if message.is_multipart() else [message]:
        if part.get_content_maintype() == "multipart" or part.get_content_disposition() == "attachment":
            continue
        raw = part.get_payload(decode=True)
        if not isinstance(raw, bytes):
            continue
        try:
            payload = raw.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:
            payload = raw.decode("utf-8", "replace")
        if part.get_content_type() == "text/plain" and not plain:
            plain = payload
        elif part.get_content_type() == "text/html" and not html_body:
            html_body = payload
    return plain, html_body


def _strip_tags(html_body: str) -> str:
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html_body)
    text = re.sub(r"(?i)<br\s*/?>|</(?:p|div|tr|td|li|h\d|table)>", "\n", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    lines = (re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in unescape(text).split("\n"))
    return "\n".join(line for line in lines if line)


def _is_code(token: str) -> bool:
    if token.isdigit():
        return not _YEAR.fullmatch(token)
    return any(c.isdigit() for c in token) and token.isupper()  # AB12CD, never a word like 0xhunter


def find_codes(subject: str, text: str) -> list[str]:
    lines = [line for line in text[:6000].splitlines() if line.strip()]
    candidates = [subject]
    for i, line in enumerate(lines):
        if _CODE_WORDS.search(line):
            candidates.append(line)
            if i + 1 < len(lines) and re.fullmatch(r"[A-Za-z0-9]{4,10}", lines[i + 1].strip()):
                candidates.append(lines[i + 1])
    codes: list[str] = []
    for chunk in candidates:
        for token in _TOKEN.findall(chunk):
            if _is_code(token) and token not in codes:
                codes.append(token)
    return codes


def find_links(plain: str, html_body: str) -> list[str]:
    """Links, the ones that confirm, verify or log in first (by URL or button text)."""
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    anchors = [(url, _strip_tags(label)) for url, label in _ANCHOR.findall(html_body)]
    for url, label in [*anchors, *((u, "") for u in _URL.findall(plain))]:
        clean = unescape(url).strip()
        if clean.startswith("http") and clean not in seen:
            seen.add(clean)
            ranked.append((0 if _LINK_WORDS.search(f"{clean} {label}") else 1, clean))
    return [url for _, url in sorted(ranked, key=lambda item: item[0])]


def extract(message: email.message.Message) -> dict[str, Any]:
    plain, html_body = _text_of(message)
    text = plain or _strip_tags(html_body)
    subject = str(message.get("Subject") or "")
    return {"date": str(message.get("Date") or ""), "from": str(message.get("From") or ""),
            "to": str(message.get("To") or ""), "subject": subject,
            "codes": find_codes(subject, text)[:5], "links": find_links(plain, html_body)[:8],
            "text": text[:600]}


def _matches(message: email.message.Message, raw_headers: str, criteria: dict[str, Any]) -> bool:
    try:
        sent = parsedate_to_datetime(str(message.get("Date") or ""))
    except (TypeError, ValueError):
        sent = None
    if sent is not None:
        sent = sent if sent.tzinfo else sent.replace(tzinfo=UTC)
        if sent < criteria["cutoff"]:
            return False
    if criteria["to"] and criteria["to"] not in raw_headers:
        return False
    if criteria["subject"] and criteria["subject"] not in str(message.get("Subject") or "").lower():
        return False
    return not (criteria["sender"] and criteria["sender"] not in str(message.get("From") or "").lower())


def _why_missed(message: email.message.Message, raw_headers: str, criteria: dict[str, Any]) -> list[str]:
    """Which filters kept a mail out, when it met at least one of the others."""
    given = [k for k in ("to", "subject", "sender") if criteria[k]]
    missed = [k for k in given if not _matches(message, raw_headers, {**_ANY_MAIL, k: criteria[k]})]
    if len(given) > 1 and len(missed) == len(given):
        return []  # nothing in common with what was asked for
    if not _matches(message, raw_headers, {**_ANY_MAIL, "cutoff": criteria["cutoff"]}):
        missed.append("since")
    names = {"sender": "sender", "to": "address"}
    return [names.get(k, k) for k in missed]


def _fetch_mail(criteria: dict[str, Any], address: str, secret: str,
                near: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Mails that meet every filter. ``near`` collects recent ones a filter kept out."""
    client = imaplib.IMAP4_SSL(setting("BAZ_MAIL_IMAP_HOST", "imap.gmail.com"), 993, timeout=30)
    try:
        client.login(address, secret)
        found: list[dict[str, Any]] = []
        since = (criteria["cutoff"] - timedelta(days=1)).strftime("%d-%b-%Y")
        for folder in ("INBOX", "[Gmail]/Spam"):
            status, _ = client.select(f'"{folder}"', readonly=True)
            if status != "OK":
                continue
            status, data = client.uid("SEARCH", f"(SINCE {since})")
            if status != "OK" or not data or not data[0]:
                continue
            for uid in reversed([u.decode() for u in data[0].split()][-SCAN_LIMIT:]):
                status, parts = client.uid("FETCH", uid, "(BODY.PEEK[])")  # PEEK: never marks as read
                raw = next((p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)), None) \
                    if status == "OK" else None
                if raw is None:
                    continue
                message = email.message_from_bytes(raw, policy=policy.default)
                end = raw.find(b"\r\n\r\n")
                headers = raw[: end if end > 0 else 8000].decode("utf-8", "replace").lower()
                if _matches(message, headers, criteria):
                    found.append({**extract(message), "folder": folder})
                    if len(found) >= MAX_MESSAGES:
                        return found
                elif near is not None and len(near) < MAX_NEAR and (why := _why_missed(message, headers, criteria)):
                    near.append({"date": str(message.get("Date") or ""), "from": str(message.get("From") or ""),
                                 "subject": str(message.get("Subject") or "")[:120], "kept_out_by": why})
            if found:
                return found
        return found
    finally:
        with contextlib.suppress(imaplib.IMAP4.error, OSError):
            client.logout()


def _clean_error(exc: Exception, boxes: list[tuple[str, str]]) -> str:
    text = str(exc)
    for _, secret in boxes:
        text = text.replace(secret, "***")
    return text[:160]


def _format_mail(found: list[dict[str, Any]], near: list[dict[str, Any]], errors: list[str]) -> str:
    lines: list[str] = []
    for n, m in enumerate(found[:MAX_MESSAGES], 1):
        lines += [f"[{n}] {m['date']} | from {m['from']} | to {m['to']} | in {m['mailbox']} {m['folder']}",
                  f"    subject: {m['subject']}"]
        if m["codes"]:
            lines.append(f"    codes: {', '.join(m['codes'])}")
        for link in m["links"]:
            lines.append(f"    link: {link[:400]}")
        lines.append(f"    text: {' '.join(m['text'].split())[:400]}")
    if not found:
        lines.append("No matching mail.")
        for item in near[:MAX_NEAR]:
            lines.append(f"near miss: {item['subject']} from {item['from']} ({item['date']}), "
                         f"kept out by: {', '.join(item['kept_out_by'])}")
        if near:
            lines.append("Call again without the filter named in kept_out_by.")
    lines += [f"mailbox problem: {e}" for e in errors]
    out = "\n".join(lines)
    return out if len(out) <= CAP else out[:CAP] + "\n[... cut; narrow with address, subject or since]"


def read_mail(address: str = "", subject: str = "", sender: str = "", since: int = 30, wait: int = 120) -> str:
    boxes = mailboxes_for(address, mailboxes())
    if not boxes:
        raise RuntimeError("No mailbox can be read: set BAZ_MAIL_APP_PASSWORD (and "
                           "BAZ_RESEARCH_EMAIL_APP_PASSWORD) to Gmail app passwords in ~/.baz/cli-config.json, "
                           "IMAP enabled. Until then ask the user for the code, or note the account as unverified.")
    criteria = {"cutoff": datetime.now(UTC) - timedelta(minutes=max(1, int(since))),
                "to": address.strip().lower(), "subject": subject.strip().lower(), "sender": sender.strip().lower()}
    deadline = time.monotonic() + max(0, min(int(wait), 240))
    while True:
        found: list[dict[str, Any]] = []
        near: list[dict[str, Any]] = []
        errors: list[str] = []
        for box, secret in boxes:
            try:
                found += [{**m, "mailbox": box} for m in _fetch_mail(criteria, box, secret, near)]
            except (imaplib.IMAP4.error, OSError) as exc:
                errors.append(f"{box}: {_clean_error(exc, boxes)}")
        if errors and len(errors) == len(boxes):
            raise RuntimeError("mailbox error: " + "; ".join(errors))
        if found or time.monotonic() >= deadline:
            return _format_mail(found, near, errors)
        time.sleep(POLL_SECONDS)


def register() -> None:
    common.tool(
        "test_accounts",
        "Keeps the test accounts of this program or target, passwords included, across hunts. Reuse "
        "saved accounts before signing up again; new_identity gives an unused research address and a "
        "strong password; never put a password in a report.",
        {"action": {"type": "string", "enum": ["list", "new_identity", "save", "update"], "description": "list, new_identity, save (adds or updates) or update (existing only)."},
         "site": {"type": "string", "description": "Host or app the account belongs to, e.g. www.example.com."},
         "email_address": {"type": "string", "description": "The account's email."},
         "password": {"type": "string", "description": "Its password."},
         "username": {"type": "string", "description": "Its username or handle, if the site has one."},
         "role": {"type": "string", "description": "attacker, victim, admin, seller, ..."},
         "status": {"type": "string", "description": "active, unverified, blocked or deleted."},
         "notes": {"type": "string", "description": "Anything the next agent needs (2FA, team id, how it was confirmed)."}},
        [], test_accounts, "👤")
    common.tool(
        "read_mail",
        "Reads signup confirmations and one-time codes from the research mailboxes and returns the codes "
        "and links already extracted. Waits for a mail to arrive, so call it right after triggering one.",
        {"address": {"type": "string", "description": "The address the mail was sent to (the alias you signed up with)."},
         "subject": {"type": "string", "description": "Only mails whose subject contains this."},
         "sender": {"type": "string", "description": "Only mails whose sender contains this."},
         "since": {"type": "integer", "description": "Only mails sent in the last N minutes (default 30)."},
         "wait": {"type": "integer", "description": "Seconds to wait for a matching mail, max 240 (default 120)."}},
        [], read_mail, "📬")
