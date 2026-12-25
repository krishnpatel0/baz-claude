---
name: reverse_engineering
description: "Reverse closed-source targets: binary triage, .NET/Java/Go/Rust/native decompilation (Ghidra headless), hidden endpoints, keys and auth logic, patch diffing to build 1-days without a public PoC."
---

# Reverse Engineering and Patch Diffing

Used when the code you need is only available compiled: desktop clients
(`desktop_applications`), mobile native libs (`android_apps`), firmware
(`iot_firmware`), agents, appliances, and vendor patches for 1-days.

## Tooling (install on demand)

```bash
# preinstalled: radare2, binutils, file, upx, jadx, gdb, strace, ltrace
sudo apt-get install -y ghidra        # on demand (large)
pipx install pyinstxtractor-ng        # PyInstaller bundles, on demand
# .NET: ilspycmd (needs the dotnet SDK, on demand); Go: GoReSym / redress on demand
```

Decompile to text for grepping. Quick, no install: `r2 -q -e scr.color=0 -c 'aaa; pdc @@f' target.bin > out.c`
(rough pseudocode). Better, with Ghidra (it ships no export script, so write one):

```bash
mkdir -p /tmp/gs /tmp/gproj; cat > /tmp/gs/Dump.java <<'EOF'
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
public class Dump extends GhidraScript {
  public void run() throws Exception {
    DecompInterface d = new DecompInterface(); d.openProgram(currentProgram);
    try (var out = new java.io.PrintWriter(getScriptArgs()[0])) {
      for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
        var r = d.decompileFunction(f, 60, monitor);
        if (r.decompileCompleted()) out.println("// " + f.getEntryPoint() + "\n" + r.getDecompiledFunction().getC());
      }
    }
  }
}
EOF
/usr/share/ghidra/support/analyzeHeadless /tmp/gproj p -import target.bin -scriptPath /tmp/gs -postScript Dump.java /tmp/out.c -deleteProject
```

## Triage order

| Step | Command | Gives |
|---|---|---|
| What is it | `file`, `checksec --file=bin` (if installed), `rabin2 -I bin` | arch, language, protections (PIE, NX, canary, RELRO) |
| Packed? | high entropy (`binwalk -E`), UPX headers | `upx -d`; PyInstaller → `pyinstxtractor`; Electron `app.asar` → `npx @electron/asar extract` |
| Strings | `strings -n 6 -e l bin; strings -n 6 bin` | URLs, API paths, keys, error messages, format strings |
| Imports | `rabin2 -i bin` | network, crypto, process execution, file APIs |
| Managed code | `ilspycmd bin.dll -o out/`; `jadx -d out app.jar` | near-source |
| Native | Ghidra decompile; follow xrefs from interesting strings/imports | logic |

## What to hunt

| Goal | Where |
|---|---|
| Hidden/undocumented API endpoints and parameters | string xrefs to URL builders; then test them as a web target |
| Auth/licensing logic done client-side | server should enforce; find the request the client sends after the check and test the server directly |
| Hardcoded secrets/keys | strings, data sections, decrypt routines (follow `AES_*`, `CCCrypt`, `Cipher.getInstance`) — validate with `secret_validation` |
| Request signing | find HMAC key derivation to forge requests to the backend |
| Local IPC / named pipes / sockets | server handlers and their auth checks (`desktop_applications`) |
| Unsafe parsing | `memcpy`/`strcpy`/`sprintf` with lengths from input → `memory_corruption` |
| Command execution | `system`, `popen`, `CreateProcess`, `ShellExecute` with input-derived strings |

## Patch diffing (1-day with no public PoC)

Open source:

```bash
git clone <repo> && cd <repo>
git log --oneline <vuln_tag>..<fixed_tag> -- <likely paths>
git diff <vuln_tag> <fixed_tag> -- '*.py' '*.java' '*.php' | less   # find the security fix
```

Signals of the fix commit: new validation/normalization, added auth decorators,
escaped output, length checks, "security" in message, linked advisory/GHSA. The
diff tells you the sink and the input; write the PoC for the old version, test
on the target's version (`version_1day`).

Closed source: download vulnerable and fixed builds; diff with BinDiff/Diaphora
in Ghidra (or `radiff2 -g` for small targets); focus on functions with changed
bounds checks or new calls to validation helpers; for .NET/Java, decompile both
and `diff -r`.

## Proof standard

- Reversing is never the finding; it explains it. Include the decompiled snippet (function name/address) that shows the flaw and the live reproduction against the in-scope target.

## Anti-patterns

- Programs often forbid reversing in their terms (EULA) — check the program's policy for client software.
- Reporting "binary not obfuscated" / "no anti-debugging".
- Hardcoded strings that are not secrets (public keys, analytics ids).
