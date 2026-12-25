---
name: dependency_cve_scanning
description: "Supply-chain / SCA playbook — scan repository lockfiles for known dependency CVEs and file them with file_finding (no dynamic PoC required)"
---

# Dependency / Supply-Chain CVE Scanning (SCA)

Use this skill on white-box / repository scans to make sure a repository pinning a
**known-vulnerable dependency** is actually reported as a finding, instead of being
discovered and then silently dropped because it cannot be dynamically exploited.

Known-CVE dependency findings are a first-class deliverable. File each one with
`file_finding`, as a known-CVE dependency finding.

## Why this skill exists

A vulnerable dependency pinned in a lockfile (e.g. `lodash@4.17.4` with a known
prototype_pollution CVE) usually cannot be dynamically PoC'd from the outside —
the vulnerable code path may not even be reachable from a running endpoint. The
normal "no report without a dynamic PoC" rule would suppress it. For these
findings the proof is the **lockfile entry + scanner output + published
advisory**, not an exploit script. This is the one explicit exception to the
dynamic-validation rule, and it applies only to known-CVE dependency findings filed this way.

## Scan procedure

Run from the repo root and store output in the shared artifact directory used by
the source-aware pass:

```bash
ART=/workspace/.source-aware
mkdir -p "$ART"

# Record the vuln DB age so a stale DB is a visible signal, not a silent clean scan.
trivy version --format json 2>/dev/null | tee "$ART/trivy-version.json"
# inspect .VulnerabilityDB.UpdatedAt / NextUpdate

# Lockfile/manifest -> known-CVE matching. Try a best-effort DB refresh first so a
# sandbox with egress gets the freshest CVEs; if the update fails, fall back to the
# cached DB instead of failing the scan. --offline-scan keeps per-package advisory
# lookups offline.
# --list-all-pkgs includes the package graph (Relationship + DependsOn) needed
# to attribute transitive CVEs to the direct dependency that introduces them.
trivy fs --scanners vuln --timeout 30m --offline-scan --list-all-pkgs \
  --format json --output "$ART/trivy-sca.json" . \
  || trivy fs --scanners vuln --timeout 30m --offline-scan --skip-db-update --list-all-pkgs \
       --format json --output "$ART/trivy-sca.json" . \
  || true
```

## Interpreting results

For each entry under `.Results[].Vulnerabilities[]` in `trivy-sca.json`, collect:

- `VulnerabilityID` — the CVE (or GHSA; prefer the CVE if both are present)
- `PkgName` and `InstalledVersion` — the affected package + pinned version
- `FixedVersion` — the version that resolves it
- `Target` — the lockfile path it came from
- `.Results[].Type` (e.g. `npm`, `pip`, `gomod`, `pom`, `gemspec`, `cargo`) — the
  package ecosystem; normalize to the registry name lowercased (`npm`, `pypi`,
  `go`, `maven`, `rubygems`, `cargo`, `composer`, `nuget`, ...)
- `CVSS` — the published advisory base score
- `PrimaryURL` / references — to verify the advisory

Deduplicate by `(CVE, PkgName, Target)` — the same CVE/package observed in two
different manifests (e.g. two workspaces of a monorepo) is two findings, one
per manifest. File one finding per CVE (`file_finding`) — do not batch
multiple CVEs into one finding.

### Attribute transitive CVEs to the direct dependency

With `--list-all-pkgs`, each `.Results[].Packages[]` entry carries `ID`
(`name@version`), `Relationship` (`direct` / `indirect`) and `DependsOn` (the
`ID`s it resolves to). For every vulnerable package that is **indirect**, walk
the `DependsOn` graph backwards to find the `direct` package(s) whose closure
contains it, then include in the finding:

- `introduced_by` — the direct dependency as `name@version` (e.g.
  `express@4.18.1`). If several direct dependencies pull it in, pick the
  primary one and name the rest in `technical_analysis`.
- `dependency_path` — the shortest resolution chain from that direct
  dependency to the vulnerable package, joined with ` > ` (e.g.
  `express@4.18.1 > body-parser@1.20.0 > qs@6.10.2`).
- Omit both when the vulnerable package is itself a direct dependency.

If the ecosystem's lockfile gives trivy no graph (`DependsOn` absent), derive
the chain from the package manager instead (`npm ls <pkg>`, `pnpm why <pkg>`,
`yarn why <pkg>`, `pipdeptree --reverse -p <pkg>`, `go mod graph`,
`mvn dependency:tree`, ...) — and if that also fails, leave the fields out
rather than guessing.

For transitive findings, `remediation_steps` must be actionable at the
**direct-dependency level**: upgrading the vulnerable package directly is
usually impossible from the app's own manifest. Say which direct dependency to
bump (a version whose closure resolves the fixed version), or how to force the
resolution (npm `overrides` / yarn `resolutions` / pnpm `pnpm.overrides` /
Maven `dependencyManagement` / Gradle resolution strategy / `go mod edit`),
not just "upgrade <vulnerable pkg> to <fixed>".

### Usage / reachability analysis (required for every dependency CVE)

Every CVE you report carries a verdict in `reachability`, the proof in
`reachability_evidence`, and every usage site in `code_locations` (see
Reporting). The verdict answers one question for THIS advisory in THIS
codebase: does the vulnerable code run here? There are three answers and no
"unknown". A finding without a verdict or without evidence is not useful to its reader,
so finish the analysis before you file.

- **`reachable`** — the advisory's vulnerable code executes in this codebase:
  application code, or a package it calls on the application's behalf, calls
  the affected function, mode or feature. Evidence: the call site as
  `file:line` and the source-to-sink trace (step 3).
- **`not_reachable`** — the package is loaded by the shipped code, but this
  CVE's vulnerable path does not execute here. Evidence: what you checked and
  why the path is dead. Typical reasons: no caller of the affected API after
  a complete search; the only call site is behind a condition that is false
  here (a polyfill for an older runtime, a flag that is off, a dev-only
  command); the parent package of a transitive dependency never references
  the affected API; the flaw sits in a mode or option this code never uses;
  the argument that triggers the flaw is a constant here.
- **`not_applicable`** — the advisory does not apply to this codebase at all:
  nothing the shipped code loads imports the package; it is build, test or
  dev tooling the artifact never executes; the installed copy is a patched or
  unaffected build; the flaw is specific to a platform this code does not run
  on; or the only code that could use it cannot be inspected (a compiled
  blob, a private bundle with no source) and nothing you can inspect reaches
  it. Evidence: the search scope and the negative result.

The verdict is per CVE, not per package. Sibling CVEs on one package usually
affect different symbols or modes (one hits a parser, another a header
check): run the check against each advisory's own affected functions and
never copy one CVE's verdict or evidence onto another. The import check
(step 1) is the only step shared across a package's CVEs.

`reachable` is not an exploit, and `not_reachable` / `not_applicable` are
not proof of safety (dynamic `import()`, reflection and framework wiring
evade static search). Say what you checked; never write "not exploitable".

**Procedure**

1. **Import check.** Search application code (exclude lockfiles, vendored
   deps, `node_modules`, build output) for imports of the vulnerable package
   under its ecosystem import name (`PyYAML` → `yaml`): `ast-grep`/`rg` for
   `import`/`require`/`from X import`. For a **transitive** dependency nothing
   in application code imports it, so walk every introducing chain from the
   lockfile (e.g. `express > body-parser > qs`) and inspect the code of the
   package one hop above the vulnerable one on each chain (`body-parser`, not
   just `express`; its installed sources, or the class references of its
   jar). Nothing imports it and no chain loads it ⇒ `not_applicable`, citing
   the scope you searched. Loaded ⇒ continue.
2. **Affected-symbol check, per CVE.** Read the advisory (GHSA/NVD/OSV
   `affected[].ecosystem_specific.imports`, the advisory text, the fix commit
   when the text is vague) for the functions, classes, options or modes that
   trigger the flaw. Search application code, and the parent package of a
   transitive dependency, for them (`ast-grep` pattern or `rg -n`; sibling
   CVEs can share one multi-pattern search per package). No caller after a
   complete search ⇒ `not_reachable`, citing the symbols and the scope. A
   caller ⇒ step 3. When the flaw is in code every use of the package runs
   (the parser the package exists for), the import itself is the call site ⇒
   step 3.
3. **Source-to-sink trace.** Start at the sink (the exact line that calls the
   affected function) and walk backwards hop by hop to the source: the entry
   point that carries the input (HTTP route, CLI argument, queue or webhook
   payload, uploaded file, config value). Read each intermediate function;
   when a hop is a thin wrapper, go one step deeper — never stop at the first
   caller. Read what reaches the function: a constant argument that cannot
   contain the triggering pattern, a flag that is off, a runtime-version
   gate, a path only a dev tool runs means the vulnerable path does not run
   ⇒ `not_reachable`, citing the condition. Otherwise ⇒ `reachable`. Write
   the chain into `reachability_evidence` as
   `entry point -> intermediate call -> package call` with a repo-relative
   `file:line` for every hop, what each hop enforces (authentication, a role
   check, validation, a size or type limit), and who controls the input. A
   trusted or operator-only source does not soften the verdict: the code
   runs, so it is `reachable`, and the trace is what tells the reader who can
   reach it; the contextual CVSS carries that.
4. **Go — govulncheck first.** When the Go toolchain and module deps are
   present, `govulncheck -format json ./... > "$ART/govulncheck.json"` gives a
   real call graph: a finding with a call stack ⇒ `reachable`, with the call
   path (entrypoint → vulnerable function) as the trace; an affected module
   with no reachable symbol ⇒ `not_reachable` when application code imports
   it (cite the govulncheck result and the import), `not_applicable` when
   nothing imports it. When govulncheck cannot analyze the module (build
   errors, missing deps), run steps 1–3 instead of guessing.

Work in severity order (critical, high and KEV first) so that if time runs
out the low tail is what is missing, and name that tail in the scan summary.
A CVE whose analysis you did not finish is neither filed with a guessed
verdict nor filed as `not_applicable`: finish it, or report the gap. Never let
the usage analysis silently drop a CVE: every advisory the scanner matched is
either filed with a verdict or named in the summary as not analyzed.

## Reporting

`file_finding` has no dedicated dependency fields (title, target, severity, cvss_vector,
summary, impact, fix, steps...). Wherever the items below name a field (`cve`,
`advisory_cvss`, `reachability`, `reachability_evidence`, `code_locations`, `introduced_by`,
`dependency_path`, `assumptions`, `contextual_cvss_*`), state that item in the
`summary`, `impact` or a step `text`; the scanner output and lockfile line can go in a step
(`command` or `file`).

File each confirmed CVE as its own finding with `file_finding`, without inventing a
PoC. Put in the text:

- the verified CVE id (no CVE, no dependency finding), package, ecosystem, installed and fixed version
- the repo-relative lockfile path and line, plus the matching scanner output line
- `introduced_by` and `dependency_path` for a transitive package
- the reachability verdict with its evidence and every import/call site as `file:line`
- the published advisory CVSS (never guessed, never lowered for lack of a PoC), and a
  contextual rating with its reasoning (`references/reporting_details.md`)
- the fix at the direct-dependency level

## Anti-patterns

- Filing without a verified CVE, batching CVEs, or dropping one for lack of a PoC.
- Claiming a verdict the evidence does not prove, or calling code "not exploitable".
- Quietly de-rating a CVE you could not analyse; state the limit instead.

## Triage reality

- A vulnerable dependency in a lockfile is a lead, not a finding, on bug-bounty programs: show the vulnerable function is reachable from attacker input in this application, ideally with a working request.
- Exceptions: actively exploited CVEs with a public trigger that works on the target (e.g. Log4Shell — `jndi_injection`), and dependency confusion (`npx_confusion`).
- Development-only dependencies, unreachable code paths and ReDoS in build tools are usually rejected.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/scan_procedure.md`:

- `references/scan_procedure.md` — the rest of "Scan procedure" (the later part of that section).
- `references/interpreting_results.md` — the rest of "Interpreting results": Reachability is a verdict on the code path, not on severity.
- `references/reporting_details.md` — the rest of "Reporting": Contextual CVSS.
