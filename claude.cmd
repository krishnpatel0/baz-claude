@echo off
rem This folder's own Claude Code; it never updates itself.
set DISABLE_AUTOUPDATER=1
set CLAUDE_CODE_AUTO_COMPACT_WINDOW=250000
rem Use the Claude login, not another provider's keys or models.
set CLAUDE_CODE_SUBAGENT_MODEL=
for /f "delims==" %%v in ('set ANTHROPIC_ 2^>nul') do set "%%v="
cd /d "%~dp0"
rem .\claude api ...: another provider, see "API mode" in README.md........
set "api="
if /i not "%~1"=="api" goto login
shift /1
for /f "delims=" %%s in ('uv run --quiet python -m baz.api settings') do set api=--settings "%%s" --permission-mode dontAsk
if not defined api exit /b 1
:login
if /i "%~1"=="resume" goto resume
if defined api ("%~dp0bin\claude.exe" %api% %1 %2 %3 %4 %5 %6 %7 %8 %9) else "%~dp0bin\claude.exe" %*
exit /b

rem .\claude resume [hunt name]: reopen the last hunt's chat and wake its agents.
:resume
set "chat="
for /f %%s in ('uv run --quiet python -m baz.hunt %2') do set "chat=%%s"
if not defined chat echo No hunt with a saved chat was found. Start .\claude and type /hunt continue. & exit /b 1
"%~dp0bin\claude.exe" %api% --resume %chat% "Go on with the hunt from exactly where it stopped: first wake every agent that was paused or cut off."
