"""`.\\claude api`: use another provider's key and stay under its requests-per-minute limit.

``key`` prints the key for Claude Code's ``apiKeyHelper``. ``wait`` is the hook that runs before
each model request: it holds the agent until a slot is free. The slots are shared by every agent
and every open hunt, because the provider counts the key, not the chat.
"""

from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path

from baz.baz_config import baz_home, setting

# The hooks can't see retries, chat titles or page-reading helpers, so stay well below the limit.
SHARE = 0.75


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
        print(setting("GATEWAY_API_KEY"))
        return
    try:
        wait(baz_home() / "api-slots.db", max(1, int(int(setting("GATEWAY_RPM", "30")) * SHARE)))
    except (OSError, ValueError, sqlite3.Error):
        time.sleep(15)  # no ledger: go slowly rather than unlimited


if __name__ == "__main__":
    main()
