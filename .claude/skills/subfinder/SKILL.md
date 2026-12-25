---
name: subfinder
description: "First recon step after scope: passive subdomain enumeration for an apex with subfinder, source and rate flags, and what to do with the names (resolve, probe, takeover check)."
---

# Subfinder CLI Playbook

Canonical syntax:
`subfinder [flags]`

High-signal flags:
- `-d <domain>` single domain
- `-dL <file>` domain list
- `-all` include all sources
- `-recursive` use **only** the sources that handle subdomains recursively (fewer sources, so fewer results; use it on a deep parent such as `corp.example.com`, not the first pass)
- `-s <sources>` include specific sources
- `-es <sources>` exclude specific sources
- `-rl <n>` global rate limit
- `-rls <source=n/s,...>` per-source rate limits
- `-proxy <http://host:port>` proxy outbound source requests
- `-silent` compact output
- `-o <file>` output file
- `-oJ, -json` JSONL output
- `-cs, -collect-sources` include source metadata (`-oJ` output)
- `-nW, -active` show only active subdomains
- `-timeout <seconds>` request timeout
- `-max-time <minutes>` overall enumeration cap

Agent-safe baseline for automation:
`subfinder -d example.com -all -rl 20 -timeout 30 -silent -oJ -o subfinder.jsonl`

Common patterns:
- Standard passive enum:
  `subfinder -d example.com -silent -o subs.txt`
- Broad-source passive enum:
  `subfinder -d example.com -all -silent -o subs_all.txt`
- Multi-domain run:
  `subfinder -dL domains.txt -all -rl 20 -silent -o subfinder_out.txt`
- Source-attributed JSONL output:
  `subfinder -d example.com -all -oJ -cs -o subfinder_sources.jsonl`
- Passive enum via explicit proxy:
  `subfinder -d example.com -all -proxy http://127.0.0.1:48080 -silent -oJ -o subfinder_proxy.jsonl`

Critical correctness rules:
- `-cs` is useful only with JSON output (`-oJ`).
- Many sources require API keys in provider config; low results can be config-related, not target-related.
- `-nW` performs active resolution/filtering and can drop passive-only hits.
- Keep passive enum first, then validate with `httpx`.

Usage rules:
- Keep output files explicit when chaining to `httpx`/`nuclei`.
- Use `-rl/-rls` when providers throttle aggressively.

Failure recovery:
- If results are unexpectedly low, drop `-recursive`, use `-all` and check the provider config/API keys.
- If provider errors appear, lower `-rl` and apply `-rls` per source.
- If runs take too long, lower scope or split domain batches.


## Reading results

- Order: scope check, this passive pass into `/workspace/recon/<domain>/subs/`, permutations (`asset_discovery`), then resolve, then `httpx`.
- Subfinder output is passive and includes historical names: many won't resolve. Resolve with `dnsx -l subs.txt -resp -a -cname` before probing.
- A random name that resolves means wildcard DNS: compare answers with it before believing a list.
- CNAMEs to third-party services → `subdomain_takeover` candidates.
- Names that resolve only internally (RFC1918 answers) reveal internal naming and are useful for SSRF/vhost guessing (`vhost_and_visual_recon`), not for direct testing.
- Feed live hosts to `httpx` for titles/tech and screenshots.
- More sources: certificate transparency, ASN sweeps and permutations in `asset_discovery`; organisation-level sources in `osint_org`.

