"""One shell command in the hunt's sandbox."""

from __future__ import annotations

import shlex
import time

from . import common

KEEP = 30_000  # characters of output the model gets


def terminal(command: str, timeout_s: int = 300, background: bool = False) -> str:
    if background:
        log = f"/workspace/.jobs/{time.strftime('%H%M%S')}-{time.monotonic_ns() % 1000}.log"
        status, output = common.sandbox(
            f"mkdir -p /workspace/.jobs; setsid nohup bash -lc {shlex.quote(command)} >{log} 2>&1 </dev/null & echo pid $!")
        return f"Started ({output.strip()}). Output goes to {log}." if status == 0 else output
    status, output = common.sandbox(command, timeout=min(max(timeout_s, 5), 1800))
    if len(output) > KEEP:
        output = (f"{output[:KEEP * 2 // 3]}\n\n[... {len(output) - KEEP:,} characters left out: write to a file and search it ...]"
                  f"\n\n{output[-KEEP // 3:]}")
    return output if status == 0 else f"{output}\n[exit code {status}]"


def register() -> None:
    common.tool(
        "terminal",
        "Run a bash command in the hunt's Kali sandbox, which has the security tools and records its web traffic in Caido. "
        "All agents share it. Each call is a new shell in /workspace. Anything that runs or waits longer than a minute goes in the background, so you can hunt on meanwhile.",
        {"command": {"type": "string"},
         "timeout_s": {"type": "integer", "description": "Default 300, at most 1800."},
         "background": {"type": "boolean", "description": "Return at once; the output goes to a log file."}},
        ["command"], terminal)
