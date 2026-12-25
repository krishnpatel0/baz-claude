"""Baz's tools for Claude Code: a local tool server that Claude Code starts by itself (.mcp.json).

It speaks MCP over stdin/stdout: one JSON message per line. Every chat gets its own server, so every
chat has its own hunt; the sandbox goes away when the chat ends (see common.start_container).
"""

from __future__ import annotations

import base64
import io
import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
from typing import Any

from . import common

MODULES = ("hunt", "terminal", "board", "browser", "proxy", "dork", "intel", "accounts", "findings")
GUARDED = ("terminal", "browser_exec", "proxy_replay")
MAX_PICTURE = 1568  # larger ones are scaled down by the model anyway


def _picture(path: str) -> dict[str, str]:
    from PIL import Image

    image = Image.open(common.host_path(path)).convert("RGB")
    image.thumbnail((MAX_PICTURE, MAX_PICTURE))
    data = io.BytesIO()
    image.save(data, "JPEG", quality=80)
    return {"type": "image", "mimeType": "image/jpeg", "data": base64.b64encode(data.getvalue()).decode()}


def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name not in common.TOOLS:
        return {"content": [{"type": "text", "text": f"No tool called {name}."}], "isError": True}
    try:
        if name in GUARDED and (host := common.excluded_host(json.dumps(arguments))):
            raise ValueError(f"{host} is on the program's out-of-scope list, so this was not sent.")
        result = common.TOOLS[name]["run"](arguments)
        picture = result.pop("picture", None) if isinstance(result, dict) else None
        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
        content: list[dict[str, str]] = [{"type": "text", "text": text}]
        if picture:
            content.append(_picture(picture))
        return {"content": content}
    except Exception as error:  # noqa: BLE001 - the model fixes its call from the message
        return {"content": [{"type": "text", "text": f"{type(error).__name__}: {error}"}], "isError": True}


def answer(message: dict[str, Any]) -> dict[str, Any] | None:
    method, params = message.get("method"), message.get("params") or {}
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "baz", "version": "1.0.0"}}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [tool["schema"] for tool in common.TOOLS.values()]}
    if method == "tools/call":
        return call(params.get("name", ""), params.get("arguments") or {})
    return None


def main() -> None:
    # Keep the two pipes to ourselves: a program we start, or a stray print, must never touch them.
    incoming, outgoing = os.fdopen(os.dup(0), "rb"), os.fdopen(os.dup(1), "wb")
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    os.dup2(2, 1)
    for name in MODULES:
        import_module(f".{name}", __package__).register()
    import_module(".hunt", __package__).reconnect()
    lock = threading.Lock()

    def reply(message: dict[str, Any]) -> None:
        common.CALL.set(re.sub(r"[^A-Za-z0-9]", "", str(message["id"])))
        result = answer(message)
        body = {"result": result} if result is not None else {"error": {"code": -32601, "message": "Unknown method"}}
        line = json.dumps({"jsonrpc": "2.0", "id": message["id"], **body}, ensure_ascii=False).encode() + b"\n"
        with lock:
            outgoing.write(line)
            outgoing.flush()

    with ThreadPoolExecutor(32) as pool:
        for line in incoming:
            message = json.loads(line) if line.strip() else {}
            if message.get("method") == "notifications/cancelled":  # the user pressed Esc or stopped the agent
                pool.submit(common.stop_call, re.sub(r"[^A-Za-z0-9]", "", str(message["params"].get("requestId"))))
            elif "method" in message and "id" in message:  # the rest are notifications
                pool.submit(reply, message)
        common.stop_container()
        os._exit(0)  # nobody is listening any more: do not wait for a slow download


if __name__ == "__main__":
    main()
