"""What every tool shares: the current hunt, its sandbox and a registration helper.

``hunt.py`` fills ``HUNT`` when a hunt starts: its name (HUNT_ID), its folder on this computer (HUNT_DIR,
/workspace in the sandbox) and the local ports of Caido and of the browser windows.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import subprocess
import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from pathlib import Path, PurePosixPath
from typing import Any

HUNT: dict[str, str] = {}
TOOLS: dict[str, dict[str, Any]] = {}
IMAGE = "baz-claude:dev"
CALL: ContextVar[str] = ContextVar("CALL", default="")  # the tool call being answered, so that stopping it stops its commands
_stopped: set[str] = set()
_lock = threading.Lock()
_sandbox: subprocess.Popen | None = None
_URL_HOST = re.compile(r"https?://(?:[^/\s\"'@]*@)?([a-z0-9.-]+)", re.IGNORECASE)
# Straight to the internet, not through Caido: lookups that never touch the target.
_DIRECT = ("localhost,127.0.0.1,api.projectdiscovery.io,cveawg.mitre.org,nvd.nist.gov,services.nvd.nist.gov,www.cisa.gov,"
           "api.osv.dev,api.shodan.io,internetdb.shodan.io,crt.sh,web.archive.org,otx.alienvault.com,urlscan.io,"
           "api.hackertarget.com,sourcegraph.com,raw.githubusercontent.com,wordlists-cdn.assetnote.io,wordlists.assetnote.io,"
           "www.wpvulnerability.net,api.github.com,registry.npmjs.org,pypi.org,files.pythonhosted.org")


def _value(name: str) -> str:
    return HUNT.get(name) or os.environ.get(name, "")


def hunt_id() -> str:
    return _value("HUNT_ID")


def hunt_dir() -> Path:
    """The host folder of this hunt; the sandbox sees it as /workspace."""
    path = _value("HUNT_DIR")
    if not path:
        raise RuntimeError("No hunt is running: start one with the `hunt` tool.")
    folder = Path(path)
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def proxy_url() -> str:
    return f"http://127.0.0.1:{_value('HUNT_PROXY_PORT') or 48080}"


def host_path(path: str) -> Path:
    """Host path of a file an agent named: /workspace/x, a relative path or a host path."""
    text = str(path).strip()
    if text.startswith("/workspace"):
        relative = PurePosixPath(text).relative_to("/workspace")
        found = (hunt_dir() / Path(*relative.parts)).resolve()
        if not found.is_relative_to(hunt_dir().resolve()):
            raise ValueError(f"{path} is outside the workspace")
        return found
    candidate = Path(text)
    return candidate if candidate.is_absolute() else (hunt_dir() / candidate)


def targets() -> list[str]:
    """What this hunt was given to test, a program's list included."""
    try:
        return json.loads((hunt_dir() / "hunt.json").read_text(encoding="utf-8")).get("targets") or []
    except (OSError, ValueError):
        return []


def excluded_host(text: str) -> str:
    """The first host in ``text`` that the program lists as out of scope, or ""."""
    scope_file = hunt_dir() / "program" / "scope.json"
    if not scope_file.exists():
        return ""
    from .program import excluded_by

    scope = json.loads(scope_file.read_text(encoding="utf-8"))
    for host in dict.fromkeys(_URL_HOST.findall(text)):
        if excluded_by(host, scope.get("scan_targets", []), scope.get("exclusions", [])):
            return host
    return ""


def _start_container() -> subprocess.Popen:
    """The sandbox lives as long as this process: ``cat`` waits on our pipe, so when the chat ends or crashes the
    pipe closes, cat ends and Docker removes the container. Browser logins are in a volume and survive."""
    from .baz_config import setting

    # Takes a second when nothing changed. Built on the big tools image, which has to be there already.
    built = subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(Path(__file__).resolve().parents[1] / "sandbox")],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if built.returncode:
        raise RuntimeError(f"The sandbox image could not be built: {(built.stderr or built.stdout).strip()[-600:]}")
    keys = {"SHODAN_API_KEY": setting("SHODAN_API_KEY"), "GOOGLE_PLAY_EMAIL": setting("BAZ_GOOGLE_PLAY_EMAIL"),
            "GOOGLE_PLAY_AAS_TOKEN": setting("BAZ_GOOGLE_PLAY_AAS_TOKEN")}
    keys = {name: value for name, value in keys.items() if value}
    proxy = "http://127.0.0.1:48080"
    values = {"http_proxy": proxy, "https_proxy": proxy, "ALL_PROXY": proxy, "NO_PROXY": _DIRECT, "PYTHONUNBUFFERED": "1", "BAZ_DIRECT_TOOLS": "none",
              "CURL_HOME": "/workspace"}  # its .curlrc hides the proxy's own CONNECT answer
    command = ["docker", "run", "--rm", "-i", "--init", "--name", _name(), "--label", f"baz.hunt={hunt_id()}",
               "--cap-drop=ALL", *(f"--cap-add={cap}" for cap in (
                   "DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "AUDIT_WRITE", "KILL", "NET_RAW", "NET_ADMIN",
                   "NET_BIND_SERVICE")),
               "--cpus=6", "--memory=6g", "--shm-size=2g", "--pids-limit=4096", "--add-host=host.docker.internal:host-gateway",
               f"--publish=127.0.0.1:{_value('HUNT_PROXY_PORT')}:48080", f"--publish=127.0.0.1:{_value('HUNT_SCREEN_PORT')}:6080",
               "-v", f"{hunt_dir()}:/workspace", "-v", f"{_name()}-browsers:/home/pentester/browsers",
               *(f"--env={name}={value}" for name, value in values.items()), *(f"--env={name}" for name in keys), IMAGE, "cat"]
    for _ in range(25):  # after a chat was closed, its sandbox takes some seconds to go
        if not subprocess.run(["docker", "ps", "-aq", "--filter", f"name=^{_name()}$"], capture_output=True, check=False).stdout.strip():
            break
        time.sleep(1)
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env={**os.environ, **keys})


def _name() -> str:
    return f"baz-{hunt_id()}"


def container() -> str:
    """Name of this hunt's sandbox, started on first use."""
    global _sandbox
    name = _name()  # says so when there is no hunt
    hunt_dir()
    with _lock:
        if _sandbox is None or _sandbox.poll() is not None:
            _sandbox = _start_container()
            _wait_for_proxy(name)
        return name


def stop_container() -> None:
    global _sandbox
    with _lock:
        if _sandbox and _sandbox.poll() is None:
            _sandbox.stdin.close()
            try:
                _sandbox.wait(20)
            except subprocess.TimeoutExpired:
                subprocess.run(["docker", "rm", "-f", _name()], capture_output=True, check=False)
        _sandbox = None


def _wait_for_proxy(cid: str, seconds: int = 120) -> None:
    """The entrypoint writes proxy.sh once Caido answers and has a project."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if _sandbox.poll() is not None:
            raise RuntimeError(f"The sandbox did not start. Is Docker running? {_sandbox.stderr.read().decode(errors='replace')[-500:]}")
        ready = subprocess.run(["docker", "exec", cid, "test", "-s", "/etc/profile.d/proxy.sh"],
                               capture_output=True, timeout=20, check=False)
        if ready.returncode == 0:
            return
        time.sleep(1)


def sandbox(command: str, *, timeout: float = 60, stdin: str | None = None) -> tuple[int, str]:
    """Run bash in the sandbox; returns (exit code, stdout+stderr). Never raises on a failed command.
    ``timeout`` runs inside, because ending ``docker exec`` leaves its processes running."""
    if host := excluded_host(command):
        raise ValueError(f"{host} is on the program's out-of-scope list, so this was not run.")
    name, call = container(), CALL.get()
    if call in _stopped:
        raise RuntimeError("This call was stopped.")
    note, started = f"echo $$ >>/tmp/call-{call}; " if call else "", time.monotonic()
    try:
        done = subprocess.run(
            ["docker", "exec", "-i", "-w", "/workspace", name, "bash", "-c",
             f'{note}exec timeout -k 5 {timeout:.0f} bash -lc "$1"', "bash", command],
            input=(stdin or "").encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout + 15, check=False)
        code, output = done.returncode, done.stdout
    except subprocess.TimeoutExpired as exc:
        code, output = 124, exc.stdout or b""
    text = output.decode("utf-8", "replace").replace("\r\n", "\n")
    if code in (124, 137) and time.monotonic() - started >= timeout:
        return 124, f"{text}\n[timed out after {timeout:.0f}s and was stopped]"
    return code, text


def stop_call(call: str) -> None:
    """End the commands of a tool call the user stopped; ``timeout`` passes the signal on to all it started."""
    _stopped.add(call)
    if _sandbox and _sandbox.poll() is None:
        subprocess.run(["docker", "exec", _name(), "bash", "-c", f"for p in $(cat /tmp/call-{call} 2>/dev/null); do "
                        '[ "$(cat /proc/$p/comm 2>/dev/null)" = timeout ] && kill "$p"; done'],
                       capture_output=True, timeout=20, check=False)


def tool(name: str, description: str, properties: dict[str, Any], required: list[str],
         run: Callable[..., Any], emoji: str = "") -> None:
    """Offer ``run(**arguments)`` to Claude Code. ``run`` may be sync or async and returns a string or something
    JSON can hold; a ``picture`` key in a dict is the path of an image to show with it."""
    if "agent" in inspect.signature(run).parameters:
        properties = {**properties, "agent": {"type": "string", "description": "Your own name: the one in your task, or 'lead'."}}

    def handler(args: dict[str, Any]) -> Any:
        result = run(**{k: v for k, v in args.items() if k in properties and v is not None})
        result = asyncio.run(result) if inspect.iscoroutine(result) else result
        if unknown := [k for k in args if k not in properties]:
            note = f"Ignored, {name} has no such argument: {', '.join(unknown)}. It takes {', '.join(properties)}."
            return {**result, "note": note} if isinstance(result, dict) else f"{result}\n[{note}]" if isinstance(result, str) else result
        return result

    TOOLS[name] = {"run": handler, "schema": {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": properties, "required": required}}}
