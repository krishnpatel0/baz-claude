# dependency_cve_scanning: reporting details

Reference material for the `dependency_cve_scanning` skill, moved out of SKILL.md unchanged.

## Reporting (continued)
### Contextual CVSS

The published score rates the CVE in the abstract. `contextual_cvss_breakdown`
rates it **here**, in this codebase, and every dependency report must carry
one. It is the same 8-metric CVSS v3.1 object as a
normal finding's `cvss_breakdown` (`attack_vector`, `attack_complexity`,
`privileges_required`, `user_interaction`, `scope`, `confidentiality`,
`integrity`, `availability`). You never pass a score: the contextual score and
vector are computed from the breakdown, and when you provide one it determines
the finding's severity. `advisory_cvss` stays the published reference.

Start from the advisory's own published metrics and change only what your
evidence proves is different in this codebase:

- `attack_vector` `N`/`A`/`L`/`P` — as deployed. A library reached only by a
  local CLI is `L`, not `N`.
- `attack_complexity` `L`/`H` — raise to `H` when the vulnerable path needs a
  precondition the code enforces (input validation, a non-default flag, an
  internal-only route).
- `privileges_required` `N`/`L`/`H`, `user_interaction` `N`/`R` — what this
  deployment requires before the path is reachable.
- `scope` `U`/`C` — whether exploitation here escapes the component boundary.
- `confidentiality`/`integrity`/`availability` `N`/`L`/`H` — the impact in this
  codebase. A `not_applicable` package the build still ships is usually `N`
  across all three.

Ground every metric in the **source-to-sink trace** from the usage analysis
(step 3 above), not in a general impression of the package. Derive the metrics
from that chain: `attack_vector`, `privileges_required`, and `user_interaction`
come from what the source requires; `attack_complexity` comes from the
preconditions the hops enforce; `confidentiality`, `integrity`, and
`availability` come from the data and privileges available at the sink.

When you have no source-to-sink trace, still rate the finding: copy the
published metrics, change only the metrics the usage level itself proves, and
say so in the reasoning. For example, for a `not_applicable` package that the
build still ships, keep the published metrics and lower `confidentiality`,
`integrity`, and `availability` to `N`, because no code path reaches the
vulnerable symbol. Never invent a hop you did not read.

`contextual_cvss_reasoning` is required with the breakdown. Write two to four
sentences that another engineer can check without opening the repository. Name
the chain hop by hop as `entry point -> intermediate call -> package call`, with
a repository-relative `file:line` for each hop, say who controls the input, and
say what the contextual rating changes. Example: lowering `attack_vector` to
`L` and `confidentiality` to `L` with "The only caller of `yaml.load` is
`parse_manifest` in `scripts/import.py:88`, which `cli/commands.py:212` invokes
for an operator-supplied path behind the `--allow-unsafe-import` flag that
`deploy/prod.yaml` never sets. No HTTP route reaches that function, so an
attacker must already hold shell access on the job host, and the parsed data is
build metadata rather than customer records."

When the published rating already fits this codebase, repeat the published
metrics in the breakdown and say in the reasoning that the deployment matches
the advisory. A contextual rating is a claim you must be able to defend, and it
never replaces `advisory_cvss` as the published reference.

Verify the CVE with `WebSearch` when available before reporting. Never guess or
hallucinate a CVE id.
