"""Optional keys and mailbox settings, read the way Baz reads them.

The environment wins; otherwise the ``env`` block of ``~/.baz/cli-config.json`` (upper-cased
keys). The file is read on every call so an edit takes effect without a restart. Values are
only ever handed to the code that needs them, never printed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path


def baz_home() -> Path:
    return Path.home() / ".baz"


def _file_env() -> dict[str, str]:
    try:
        data = json.loads((baz_home() / "cli-config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    env = data.get("env") if isinstance(data, dict) else None
    return {str(k).upper(): str(v) for k, v in env.items() if v not in (None, "")} if isinstance(env, dict) else {}


def setting(name: str, default: str = "") -> str:
    return os.environ.get(name) or _file_env().get(name.upper()) or default
