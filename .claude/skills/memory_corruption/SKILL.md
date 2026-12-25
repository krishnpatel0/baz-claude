---
name: memory_corruption
description: "Memory-safety bugs in programs that pay for them (curl, OSS libraries, browsers, IoT, native services): libFuzzer/AFL++ with sanitizers, crash triage, exploitability, reproducer plus analysis."
---

# Memory Corruption

Programs like curl, the Internet Bug Bounty, browser vendors, IoT vendors and
native-code products pay for memory-safety bugs. They want: a **reproducer**, a
**sanitizer trace**, the **root cause**, and a reasoned **exploitability**
assessment — not a weaponized exploit.

## Find

Preinstalled: `clang`, `gdb`, `qemu-<arch>`. The libFuzzer and sanitizer runtimes are not, so
`-fsanitize=fuzzer,address` fails to link until you run:

```bash
sudo apt-get update && sudo apt-get install -y libclang-rt-21-dev   # match `clang --version`
```

| Approach | How |
|---|---|
| Existing fuzz targets | many projects ship them (`tests/fuzz`, OSS-Fuzz `projects/<name>`); build with ASan/UBSan and run |
| libFuzzer harness | `clang -g -O1 -fsanitize=fuzzer,address,undefined harness.c lib.a -o fuzz && ./fuzz corpus/ -max_total_time=3600` |
| Binaries and CLIs | `sudo apt-get install -y afl++`: `afl-clang-fast` to rebuild from source; `-Q` (QEMU mode, if the package ships it) for closed binaries |
| Code review | length arithmetic, `memcpy`/`strcpy`/`sprintf`, integer conversions (`size_t` ↔ `int`), off-by-one in loops, lifetime of objects across callbacks (UAF), error paths that free then continue, reference counting |
| Variant analysis | after a CVE, grep for the same pattern elsewhere in the codebase (CodeQL/`opengrep` patterns) |
| Network services | protocol fuzzers (boofuzz) against a **local** build, never production |

Always fuzz a **local build** of the in-scope version; never fuzz production services.

## Triage a crash

```bash
./fuzz crash-<hash>                 # ASan report: type, read/write, size, stack, alloc/free stacks
# deduplicate by top frames; minimize
./fuzz -minimize_crash=1 -runs=100000 crash-<hash>
gdb -q --args ./bin crash-<hash>    # registers, controlled values (non-ASan build)
```

| ASan type | Exploitability lean |
|---|---|
| heap-buffer-overflow WRITE (size/content controlled) | high |
| heap-use-after-free WRITE / READ of object with function pointers/vtables | high |
| stack-buffer-overflow WRITE | high if no canary bypass needed / medium |
| double-free | medium-high |
| out-of-bounds READ | info leak (medium) — can defeat ASLR in chains |
| null deref | low (DoS) unless kernel/privileged context |
| integer overflow (UBSan) leading to small allocation | depends on subsequent write |
| assertion / abort | DoS (often out of scope) |

Questions to answer in the report: Is it reachable from the in-scope attack
surface (network input? file the user opens? only via API misuse)? What does the
attacker control (offset, length, content)? Default build or only unusual
options? Which versions are affected (bisect with `git bisect run`)?

Before reporting, check it is real: reproduce on the latest commit, outside your harness (the shipped CLI or
a few lines using only documented API calls), and confirm that a well-formed input of the same shape runs
clean. A crash that needs your harness to pass wrong lengths or skip init is a harness bug.

## Report format

1. Summary: component, version/commit range, bug type, attack surface.
2. Reproducer: minimized input file (base64 if binary) + exact command; build flags.
3. Sanitizer output (full).
4. Root cause: annotated source lines.
5. Exploitability assessment: control, primitive, mitigations in default builds.
6. Suggested fix.

## Anti-patterns

- Reporting crashes in test code, fuzz harness bugs, or API misuse not reachable by an attacker (curl rejects many of these).
- Claiming RCE without analysis; claiming "DoS" for a crash that needs local config edits.
- AI-generated "vulnerability" reports without a real reproducer — maintainers (curl especially) close and ban.
- Fuzzing production endpoints.
