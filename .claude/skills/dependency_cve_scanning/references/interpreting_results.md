# dependency_cve_scanning: interpreting results

Reference material for the `dependency_cve_scanning` skill, moved out of SKILL.md unchanged.

## Interpreting results (continued)
### Reachability is a verdict on the code path, not on severity

Do NOT suppress or downgrade a known CVE because its vulnerable code path is
not reached. Report it with its verdict, set `advisory_cvss` from the
advisory, put what the analysis proved in `reachability_evidence`, and use
`assumptions` for anything softer. If you *can* actually trigger the
vulnerable path or chain it into a dynamic exploit, additionally report that
as a normal dynamic finding with its own `file_finding` (the standalone
CVE stays in its own known-CVE dependency finding).
