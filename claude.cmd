@echo off
rem This folder's own Claude Code; it never updates itself.
set DISABLE_AUTOUPDATER=1
set CLAUDE_CODE_AUTO_COMPACT_WINDOW=250000
rem Use the Claude login, not another provider's keys.
for %%v in (ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL ANTHROPIC_MODEL) do set "%%v="
cd /d "%~dp0"
rem                    
if /i "%~1"=="resume" goto resume
"%~dp0bin\claude.exe" %*
exit /b

rem .\claude resume [hunt name]: reopen the last hunt's chat and wake its agents.
:resume
set "chat="
for /f %%s in ('uv run --quiet python -m baz.hunt %2') do set "chat=%%s"
if not defined chat echo No hunt with a saved chat was found. Start .\claude and type /hunt continue. & exit /b 1
"%~dp0bin\claude.exe" --resume %chat% "Go on with the hunt from exactly where it stopped: first wake every agent that was paused or cut off."
