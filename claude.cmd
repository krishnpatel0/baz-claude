@echo off
rem The Claude Code of this folder only; it does not install or update itself anywhere else.
set DISABLE_AUTOUPDATER=1
rem Use the Claude login, not keys or models left in the environment for another provider.
for %%v in (ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL ANTHROPIC_MODEL) do set "%%v="
cd /d "%~dp0"
if /i "%~1"=="resume" goto resume
"%~dp0bin\claude.exe" %*
exit /b

rem .\claude resume [hunt name]: reopen the last hunt's chat and wake its agents.
:resume
set "chat="
for /f %%s in ('uv run --quiet python -m baz.hunt %2') do set "chat=%%s"
if not defined chat echo No hunt with a saved chat was found. Start .\claude and type /hunt continue. & exit /b 1
"%~dp0bin\claude.exe" --resume %chat% "Go on with the hunt from exactly where it stopped: first wake every agent that was paused or cut off."
