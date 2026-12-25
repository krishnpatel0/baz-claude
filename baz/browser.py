"""The hunt's browser: real Chromium windows inside the sandbox (sandbox/hunt-browser). Scripts see the hunt's
folder and nothing else of this computer."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path

from . import accounts, common
from .baz_config import baz_home

_SESSION = {"type": "string", "description": "Name of the identity, e.g. attacker. Agents using the same name share its login, each in a window of their own."}
_sign_in: dict[str, subprocess.Popen] = {}  # the sign-in windows open on the user's computer, by session
_IMAGE = re.compile(r"/workspace/[^\s\"'<>|]+\.(?:png|jpe?g|webp)", re.IGNORECASE)


def _run(action: str, session: str, *rest: str, agent: str = "", stdin: str = "", timeout: float = 90, env: str = "") -> tuple[int, str]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", session):
        raise ValueError("A session name has 1-64 letters, digits, dashes or underscores.")
    words = " ".join([action, session, *rest])
    return common.sandbox(f"{env} AGENT={re.sub(r'[^A-Za-z0-9]', '', agent)[-24:] or 'lead'} timeout {timeout:.0f} hunt-browser {words}", stdin=stdin, timeout=timeout + 15)


def browser_exec(code: str, session: str = "main", timeout_s: int = 120, agent: str = ""):
    try:
        compile(code, "code", "exec")
    except SyntaxError as error:
        if "await" in str(error):  # the helpers aren't async, but models like to write it
            code = re.sub(r"^((?:\w+ *= *)?)await +", r"\1", code, flags=re.MULTILINE)
    started = time.time()
    status, output = _run("run", session, agent=agent, stdin=code, timeout=min(max(timeout_s, 5), 600))
    if status == 124:
        output += f"\nStopped after {timeout_s}s. Split the work into smaller calls or raise timeout_s."
    result = {"success": status == 0, "session": session, "output": output}
    for path in reversed(_IMAGE.findall(output)):
        picture = common.host_path(path)
        if picture.is_file() and picture.stat().st_mtime >= started - 2:
            result["picture"] = path
            break
    return result


def close_windows(agent: str) -> str:
    """A finished agent's windows; the sessions and their logins stay for the others."""
    status, output = _run("close", "-", agent=agent, timeout=60)
    return output[-300:] if status else "Closed."


def _to_front(wanted: Callable[[int, str], bool]) -> None:
    """Bring the user the window that is waiting for them: on screen, maximized, in front. ``wanted`` gets each
    window's process id and title."""
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32")
    found: list[int] = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def look(window, _):
        pid, title = wintypes.DWORD(), ctypes.create_unicode_buffer(300)
        user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
        user32.GetWindowTextW(window, title, 300)
        if title.value and user32.IsWindowVisible(window) and wanted(pid.value, title.value):
            found.append(window)
        return True

    for _ in range(40):
        user32.EnumWindows(look, 0)
        if found:
            break
        time.sleep(0.25)
    else:
        return
    window = wintypes.HWND(found[0])
    user32.ShowWindow(window, 9)  # restored first: a maximized window cannot be moved back on screen
    user32.SetWindowPos(window, None, 40, 40, 1200, 800, 0x0004)
    user32.ShowWindow(window, 3)  # maximized
    user32.keybd_event(0x12, 0, 0, 0)  # Windows lets a program take the focus only after a key press: Alt
    user32.SetForegroundWindow(window)
    user32.keybd_event(0x12, 0, 2, 0)


def browser_window(session: str, show: bool, agent: str = "") -> str:
    if not show:
        _run("hide", session)
        return "The window is closed to the user again."
    password = secrets.token_hex(4)
    status, output = _run("show", session, agent=agent, env=f"VNC_PASSWORD={password}")
    if status:
        raise RuntimeError(output.strip())
    link = (f"http://127.0.0.1:{common._value('HUNT_SCREEN_PORT')}/vnc.html#autoconnect=1&resize=scale&password={password}"
            f"&path=websockify%3Ftoken%3D{session}")
    webbrowser.open(link)
    _to_front(lambda _, title: "noVNC" in title)
    return f"The window opened in the user's browser. If they don't see it, give them this link: {link}"


def _own_chrome(session: str, *args: str) -> Path:
    """Start the user's real browser with a profile kept for this role. Returns the profile's folder."""
    found = [Path(os.environ.get(root, ""), path) for path in (r"Google\Chrome\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe")
             for root in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    program = next((str(p) for p in found if p.is_file()), None) or shutil.which("google-chrome") or shutil.which("chromium")
    if not program:
        raise RuntimeError("Neither Chrome nor Edge is installed on the user's computer.")
    profile = baz_home() / "sign-in" / session
    profile.mkdir(parents=True, exist_ok=True)
    for _ in range(40):  # Chrome takes a moment to exit
        if not ((profile / "lockfile").exists() or (profile / "SingletonLock").is_symlink()):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("The sign-in window is still open. Ask the user to close it, then call this again.")
    (profile / "DevToolsActivePort").unlink(missing_ok=True)
    _sign_in[session] = subprocess.Popen([program, f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
                      "--disable-background-mode", "--restore-last-session",  # keeps logins that end with the browser
                      *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return profile


def _saved_login(session: str, url: str, domain: str) -> dict:
    """The login the user left for one site: its cookies and localStorage, nothing of any other site."""
    from websockets.sync.client import connect

    profile = _own_chrome(session, "--remote-debugging-port=0", "--window-position=-32000,-32000", "about:blank")
    port_file, deadline = profile / "DevToolsActivePort", time.time() + 20
    while not (port_file.exists() and port_file.read_text().count("\n")):
        if time.time() > deadline:
            raise RuntimeError("The user's browser did not start.")
        time.sleep(0.2)
    port, path = port_file.read_text().split()[:2]
    with connect(f"ws://127.0.0.1:{port}{path}", proxy=None, max_size=None) as chrome:
        def call(method: str, tab: str = "", **params):
            chrome.send(json.dumps({"id": 1, "method": method, "params": params, **({"sessionId": tab} if tab else {})}))
            while (answer := json.loads(chrome.recv(timeout=30))).get("id") != 1:
                pass
            return answer.get("result", {})

        try:
            page = call("Target.createTarget", url=url)["targetId"]
            tab = call("Target.attachToTarget", targetId=page, flatten=True)["sessionId"]
            time.sleep(6)  # the app renews its login while it loads
            storage = call("Runtime.evaluate", tab, expression="JSON.stringify([location.hostname, {...localStorage}])")
            host, stored = json.loads(storage.get("result", {}).get("value") or '["", {}]')
            cookies = call("Storage.getCookies").get("cookies", [])
        finally:
            call("Browser.close")
    keep = ("name", "value", "domain", "path", "secure", "httpOnly", "sameSite")
    return {"url": url, "storage": stored if f".{host}".endswith(f".{domain}") else {}, "cookies": [
        {k: c[k] for k in keep if k in c} | ({"expires": c["expires"]} if c.get("expires", -1) > 0 else {})
        for c in cookies if f".{c['domain'].lstrip('.')}".endswith(f".{domain}") and c["name"] not in ("cf_clearance", "__cf_bm")]}


def own_browser_login(session: str, url: str, signed_in: bool = False, agent: str = "") -> str:
    domain = accounts._domain(accounts.host_of(url))
    if domain not in {accounts._domain(accounts.host_of(t)) for t in common.targets()}:
        raise ValueError(f"{domain} is not a target of this hunt, so its login stays with the user.")
    if signed_in and not (baz_home() / "sign-in" / session).exists():
        return f"Nobody has signed in as '{session}' yet. Open the window first (signed_in=false)."
    window = _sign_in.pop(session, None)
    if window and window.poll() is None:
        if not signed_in:
            _sign_in[session] = window
            _to_front(lambda pid, _: pid == window.pid)
            return "The sign-in window is already open. Ask the user to sign in there, then call this with signed_in=true."
        # Closing the window normally would drop logins that end with the browser, so it is stopped,
        # after the half minute Chrome takes to write cookies to disk.
        time.sleep(31)
        window.kill()
        window.wait()
    if not signed_in:
        # Chrome remembers the off-screen place _saved_login gave it, so the place is given here too.
        _own_chrome(session, "--window-position=40,40", "--start-maximized", url)
        opened = _sign_in[session].pid
        _to_front(lambda pid, _: pid == opened)
        return (f"{url} opened in the user's own Chrome, in a profile kept for '{session}'. Tell them to sign in there, "
                "leave the window open and write done; keep hunting meanwhile. Then call this again with signed_in=true.")
    login = _saved_login(session, url, domain)
    if not login["cookies"] and not login["storage"]:
        return f"No login for {domain} was found. Open the window again (signed_in=false) and ask the user to sign in."
    code = f"""import json
login = json.loads({json.dumps(login)!r})
new_tab(login['url']); wait_for_load()
cdp('Network.setCookies', cookies=login['cookies'])
js('(s => {{ for (const k in s) localStorage.setItem(k, s[k]) }})(' + json.dumps(login['storage']) + ')')
goto_url(login['url']); wait_for_load()
print(page_info()['url'], js('document.body.innerText.slice(0, 400)'))"""
    status, output = _run("run", session, agent=agent, stdin=code)
    if status:
        raise RuntimeError(output.strip()[-600:])
    return (f"Moved {len(login['cookies'])} cookies and {len(login['storage'])} stored values of {domain} into the session "
            f"'{session}'. Visitors get cookies too, so look whether the page below shows the account. If it still offers "
            f"a login, nobody is signed in: open the window (signed_in=false).\n{output}")


def browser_photo(session: str, name: str = "", devtools: str = "", agent: str = "") -> dict:
    file = _shot(name or session)
    status, output = _run("photo", session, file, devtools, agent=agent)
    if status:
        raise RuntimeError(output.strip())
    return {"image": file}


def _console_code(script: str) -> str:
    """``script`` as a person pastes it into the Console: it runs there and leaves its value in ``poc``."""
    code = "\n".join(line.strip() for line in script.strip().rstrip(";").splitlines())
    arrow = re.match(r"(async\s+)?\(\s*\)\s*=>\s*", code)
    body = code[arrow.end():] if arrow else code
    if arrow and not body.startswith("{"):
        return f"poc = {'await ' if arrow[1] else ''}{body}"
    if arrow or re.match(r"(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)", code):
        return f"poc = await ({code})()"
    if ";" in code or "\n" in code:
        return f"poc = await (async () => {{ {code} }})()"
    return f"poc = {code}"


def proof(session: str, url: str = "", script: str = "", agent: str = "") -> dict:
    """Evidence for a report from the real window: the page, its open alert, or ``script`` and its result in the Console."""
    if url:
        status, output = _run("run", session, agent=agent, stdin=f"""import time
if 'dialog' in page_info(): cdp('Page.handleJavaScriptDialog', accept=True)
goto_url({url!r})
for _ in range(30):
    time.sleep(0.5)
    if 'dialog' in page_info() or js('document.readyState') == 'complete': break""")
        if status:
            raise RuntimeError(output.strip()[-600:])
    look = "info = page_info(); print(info.get('dialog') or info['url'] + '\\n' + js('document.body.innerText.slice(0, 4000)'))"
    if not script:
        image = browser_photo(session, agent=agent)["image"]
        _, seen = _run("run", session, agent=agent, stdin=f"{look}\nif 'dialog' in info: cdp('Page.handleJavaScriptDialog', accept=True)")
        return {"image": image, "seen": seen}
    image, code = _shot(session), _console_code(script)
    status, value = _run("console", session, image, agent=agent, stdin=code)
    if status or not value.strip():
        raise RuntimeError(value.strip()[-600:] or "the script returned nothing in the Console; return the proof as a value")
    shown = "\nJSON.stringify(poc)" if value.startswith(("{", "[")) else ""
    return {"image": image, "seen": value.strip(), "script": code + shown, "output": value.strip()}


def _shot(name: str) -> str:
    (common.hunt_dir() / "shots").mkdir(exist_ok=True)
    return f"/workspace/shots/{re.sub(r'[^A-Za-z0-9_-]+', '-', name)}-{time.strftime('%H%M%S')}-{secrets.token_hex(2)}.png"


def register() -> None:
    common.tool(
        "browser_exec",
        "Drive a real browser for pages with JavaScript, logins, forms and clicks. `code` is plain Python (standard "
        "library included) run in the sandbox; print() what you need back. Start it with a one-line comment that says "
        "the step in plain words. The session's window, tabs and logins persist between calls; Python variables don't.\n\n"
        "Loaded for you: new_tab(url) for the first page, goto_url(url), wait_for_load(), page_info(), js(expression) "
        "returns its value within seconds (wrap statements as (() => {...})(); loop over many pages or requests in Python, not in one js call), fill_input(selector, text), click_at_xy(x, y), "
        "capture_screenshot(path) returns a picture's path: print it and you see the picture, cdp('Domain.method', "
        "**params) for anything else in the DevTools protocol, ensure_real_tab() when a tab went stale. Functions in "
        "/workspace/.browser/agent_helpers.py are loaded into every call.",
        {"code": {"type": "string"}, "session": _SESSION,
         "timeout_s": {"type": "integer", "description": "Default 120, at most 600."}},
        ["code", "agent"], browser_exec, emoji="🌐")
    common.tool("browser_close", "Close your own browser windows when your task is done. The logins stay for the others.",
                {}, ["agent"], close_windows)
    common.tool(
        "browser_window",
        "Open a session's window in the user's own browser when a person has to act in it (CAPTCHA, SMS code, a login "
        "only they have), and close it to them afterwards.",
        {"session": _SESSION, "show": {"type": "boolean"}}, ["session", "show"], browser_window, emoji="🪟")
    common.tool(
        "own_browser_login",
        "For a site whose login needs the user's own browser (\"Continue with Google\" and the like, which refuse yours). "
        "First opens the site there and you ask the user to sign in and leave it open; then, with signed_in=true, moves "
        "that site's login into your session of the same name. The profile is kept, so on a later hunt try signed_in=true first.",
        {"session": _SESSION, "url": {"type": "string", "description": "A page of the target that has the login button."},
         "signed_in": {"type": "boolean", "description": "True once the user says they are signed in."}},
        ["session", "url"], own_browser_login, emoji="🔑")
    common.tool(
        "browser_photo",
        "Photograph a session's whole window as a person sees it, with tabs, address bar and an open alert box, for a "
        "report. Returns a path to pass as a step's image.",
        {"session": _SESSION, "name": {"type": "string", "description": "Short file name."},
         "devtools": {"type": "string", "enum": ["console", "network", "elements", "sources", "resources"],
                      "description": "Also show this DevTools panel beside the page. Reload the page afterwards "
                                     "to fill the network panel, then photograph again."}},
        ["session", "agent"], browser_photo, emoji="📷")
