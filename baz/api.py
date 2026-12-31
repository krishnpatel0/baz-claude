"""`.\\claude api`: use another provider's key and stay under its requests-per-minute limit.

``settings`` prints the settings file to start Claude Code with: ``.claude/api.json``, changed by
what the user typed in this window ($env:BAZ_LLM and friends, see ROLES). ``key`` prints the key for
Claude Code's ``apiKeyHelper``. ``wait`` is the hook that runs before each model request: it holds
the agent until a slot is free, and pauses the hunt when the 24-hour token limit is reached. Both
limits are the user's choice and off until set. There is one count for everything: all roles, models,
providers and open hunts together.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from baz.baz_config import baz_home, setting

# The hooks can't see retries, chat titles or page-reading helpers, so stay well below the limit.
SHARE = 0.75
CONFIG = Path(__file__).parent.parent / ".claude"
DAY = 86400
# What the user types -> where Claude Code looks. BAZ_LLM alone sets all of them.
ROLES = {
    "BAZ_LLM_LEAD": [("model",), ("env", "ANTHROPIC_DEFAULT_OPUS_MODEL")],
    "BAZ_LLM_HUNTER": [("modelOverrides", "claude-opus-5")],
    "BAZ_LLM_REVIEWER": [("modelOverrides", "claude-opus-5-6"), ("env", "ANTHROPIC_DEFAULT_SONNET_MODEL")],
    "BAZ_LLM_HELPER": [("env", "ANTHROPIC_DEFAULT_HAIKU_MODEL")],
}


def saved_in_windows(name: str) -> str:
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            return str(winreg.QueryValueEx(key, name)[0])
    except (ImportError, OSError):
        return ""


def typed(name: str) -> str:
    """A variable set in this window. One saved permanently belongs to the older Baz, so it doesn't count."""
    value = os.environ.get(name, "").strip()
    return "" if value == saved_in_windows(name) else value


def model_id(name: str) -> str:
    """Strix and Baz write openai/<maker>/<model>; Claude Code needs the provider's own <maker>/<model>."""
    return re.sub(r"^(openai|openrouter)/(?=[^/]+/)", "", name)


def settings() -> tuple[dict, str]:
    """The settings for this start, and one line that says what will run."""
    path = CONFIG / "api.json"
    config = json.loads((path if path.exists() else CONFIG / "api.example.json").read_text(encoding="utf-8"))
    base, key = typed("LLM_API_BASE"), typed("LLM_API_KEY")
    if bool(base) != bool(key):
        raise SystemExit("Type both LLM_API_BASE and LLM_API_KEY, so that a key never goes to the wrong provider.")
    if base:
        if not typed("BAZ_LLM"):
            raise SystemExit("Type BAZ_LLM too: the new provider's name for the model.")
        config["env"]["ANTHROPIC_BASE_URL"] = re.sub(r"/v1/?$", "", base).rstrip("/")
    elif not setting("GATEWAY_API_KEY"):
        raise SystemExit("No key: type LLM_API_BASE, LLM_API_KEY and BAZ_LLM, or save GATEWAY_API_KEY (see README).")
    for role, places in ROLES.items():
        if name := typed(role) or typed("BAZ_LLM"):
            for *parents, last in places:
                target = config
                for parent in parents:
                    target = target[parent]
                target[last] = model_id(name)
    models = config["modelOverrides"]
    return config, (f"API mode: lead {config['model']} | hunters {models['claude-opus-5']} | reviewers {models['claude-opus-5-6']}"
                    f" | {urlsplit(config['env']['ANTHROPIC_BASE_URL']).hostname} | {f'at most {limit()} requests a minute' if limit() else 'no request limit set'}")


def token_limit() -> int:
    """Tokens allowed in any 24 hours; 0 means no limit."""
    return int((typed("LLM_DAILY_TOKENS") or setting("GATEWAY_DAILY_TOKENS", "0")).replace(",", "").replace("_", ""))


def chats() -> Path:
    """Where Claude Code keeps this folder's chats, agents' ones included."""
    return Path.home() / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(CONFIG.parent))


def tokens(ledger: Path, folder: Path, now: float) -> list[tuple[float, int]]:
    """(time, tokens) of each API-mode answer in the last 24 hours, read from Claude Code's own chat records.

    Cached input counts in full. Each call reads only what was written since the last one. A Claude
    login's answers name the model ``claude-...`` and are left out.
    """
    db = sqlite3.connect(ledger, timeout=120, isolation_level=None)
    try:
        db.execute("PRAGMA busy_timeout=120000")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS chats (path TEXT PRIMARY KEY, done INTEGER)")
        db.execute("CREATE TABLE IF NOT EXISTS answers (id TEXT PRIMARY KEY, at REAL, tokens INTEGER)")
        read = dict(db.execute("SELECT path, done FROM chats"))
        for path in folder.rglob("*.jsonl"):
            stat, done = path.stat(), read.get(str(path), 0)
            if stat.st_size <= done or stat.st_mtime <= now - DAY:
                continue
            with path.open("rb") as file:
                file.seek(done)
                for line in file:
                    if not line.endswith(b"\n"):
                        break  # still being written
                    done += len(line)
                    if b'"usage"' in line and (answer := _answer(line)) and answer[1] > now - DAY:
                        # An answer is written in several lines; the last one has the full count.
                        db.execute("INSERT INTO answers VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE"
                                   " SET tokens = max(tokens, excluded.tokens)", answer)
            db.execute("INSERT OR REPLACE INTO chats VALUES (?, ?)", (str(path), done))
        db.execute("DELETE FROM answers WHERE at <= ?", (now - DAY,))
        rows = db.execute("SELECT at, tokens FROM answers ORDER BY at").fetchall()
        db.execute("COMMIT")
        return rows
    finally:
        db.close()


def _answer(line: bytes) -> tuple[str, float, int] | None:
    try:
        entry = json.loads(line)
        message = entry["message"]
        usage, model = message["usage"], message["model"]
        if model.startswith(("claude-", "<")):
            return None
        used = sum(usage.get(kind) or 0 for kind in ("input_tokens", "cache_creation_input_tokens",
                                                     "cache_read_input_tokens", "output_tokens"))
        return message["id"], datetime.fromisoformat(entry["timestamp"]).timestamp(), used
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def paused(rows: list[tuple[float, int]], limit: int) -> str:
    """Why the hunt has to pause, or nothing. It names the time when a tenth of the limit is free again."""
    used = sum(count for _, count in rows)
    if not limit or used < limit:
        return ""
    again, left = 0.0, used
    for at, count in rows:
        left -= count
        again = at + DAY
        if left <= limit * 0.9:
            break
    return (f"Hunt paused: {used / 1e6:,.0f}M of {limit / 1e6:,.0f}M tokens used in the last 24 hours. Nothing is lost. "
            f"From {datetime.fromtimestamp(again):%d %b %H:%M} a tenth is free again: go on with .\\claude api resume")


def limit() -> int:
    """Requests a minute the hunt may start, below what the user set; 0 means they set no limit."""
    rpm = int(typed("LLM_RPM") or setting("GATEWAY_RPM", "0"))
    return max(1, int(rpm * SHARE)) if rpm > 0 else 0


def wait(ledger: Path, limit: int, window: float = 60.0) -> float:
    """Take one slot, waiting until fewer than ``limit`` were taken in the last ``window`` seconds."""
    began = time.time()
    db = sqlite3.connect(ledger, timeout=120, isolation_level=None)
    try:
        db.execute("CREATE TABLE IF NOT EXISTS slots (at REAL)")
        while True:
            db.execute("BEGIN IMMEDIATE")
            now = time.time()
            db.execute("DELETE FROM slots WHERE at <= ?", (now - window,))
            taken = [at for (at,) in db.execute("SELECT at FROM slots ORDER BY at")]
            if len(taken) < limit:
                db.execute("INSERT INTO slots VALUES (?)", (now,))
                db.execute("COMMIT")
                return now - began
            db.execute("COMMIT")
            time.sleep(max(0.1, taken[-limit] + window - now))
    finally:
        db.close()


def main() -> None:
    if sys.argv[1:] == ["key"]:
        print(typed("LLM_API_KEY") or setting("GATEWAY_API_KEY"))
    elif sys.argv[1:] == ["settings"]:
        config, summary = settings()
        text = json.dumps(config, indent=2)
        # One file per choice, so a second hunt on other models doesn't change the first.
        path = Path(tempfile.gettempdir()) / f"baz-api-{hashlib.sha256(text.encode()).hexdigest()[:10]}.json"
        path.write_text(text, encoding="utf-8")
        if cap := token_limit():
            rows = tokens(baz_home() / "api-slots.db", chats(), time.time())
            summary += f"\nTokens in the last 24 hours: {sum(n for _, n in rows) / 1e6:,.0f}M of {cap / 1e6:,.0f}M"
            summary += "\n" + why if (why := paused(rows, cap)) else ""
        print(summary, file=sys.stderr)
        print(path)
    else:
        ledger = baz_home() / "api-slots.db"
        try:
            if (cap := token_limit()) and (why := paused(tokens(ledger, chats(), time.time()), cap)):
                print(json.dumps({"continue": False, "stopReason": why, "systemMessage": why}))
                return
            if most := limit():
                wait(ledger, most)
        except (OSError, ValueError, KeyError, sqlite3.Error):
            time.sleep(15)  # no ledger: go slowly rather than unlimited


if __name__ == "__main__":
    main()
