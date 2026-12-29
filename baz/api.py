"""`.\\claude api`: use another provider's key and stay under its requests-per-minute limit.

``settings`` prints the settings file to start Claude Code with: ``.claude/api.json``, changed by
what the user typed in this window ($env:BAZ_LLM and friends, see ROLES). ``key`` prints the key for
Claude Code's ``apiKeyHelper``. ``wait`` is the hook that runs before each model request: it holds
the agent until a slot is free. There is one count for everything: all roles, models, providers and
open hunts together.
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
from pathlib import Path
from urllib.parse import urlsplit

from baz.baz_config import baz_home, setting

# The hooks can't see retries, chat titles or page-reading helpers, so stay well below the limit.
SHARE = 0.75
CONFIG = Path(__file__).parent.parent / ".claude"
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
                    f" | {urlsplit(config['env']['ANTHROPIC_BASE_URL']).hostname} | at most {limit()} requests a minute")


def limit() -> int:
    return max(1, int(int(typed("LLM_RPM") or setting("GATEWAY_RPM", "30")) * SHARE))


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
        print(summary, file=sys.stderr)
        print(path)
    else:
        try:
            wait(baz_home() / "api-slots.db", limit())
        except (OSError, ValueError, KeyError, sqlite3.Error):
            time.sleep(15)  # no ledger: go slowly rather than unlimited


if __name__ == "__main__":
    main()
