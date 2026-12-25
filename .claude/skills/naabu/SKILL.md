---
name: naabu
description: "Port discovery with naabu on in-scope non-CDN addresses after live-host probing, when the program allows scanning; then nmap or exposed_services on what opens."
---

# Naabu CLI Playbook

Canonical syntax:
`naabu [flags]`

High-signal flags:
- `-host <host>` single host
- `-list, -l <file>` hosts list
- `-p <ports>` explicit ports (supports ranges)
- `-top-ports <n|full>` top ports profile
- `-exclude-ports <ports>` exclusions
- `-scan-type <s|c|syn|connect>` SYN or CONNECT scan
- `-Pn` skip host discovery
- `-rate <n>` packets per second
- `-c <n>` worker count
- `-timeout <ms>` per-probe timeout in milliseconds
- `-retries <n>` retry attempts
- `-proxy <socks5://host:port>` SOCKS5 proxy
- `-verify` verify discovered open ports
- `-j, -json` JSONL output
- `-silent` compact output
- `-o <file>` output file

Agent-safe baseline for automation:
`naabu -list hosts.txt -top-ports 100 -scan-type c -Pn -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -j -o naabu.jsonl`

Common patterns:
- Top ports with controlled rate:
  `naabu -list hosts.txt -top-ports 100 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -o naabu.txt`
- Focused web-ports sweep:
  `naabu -list hosts.txt -p 80,443,8080,8443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Single-host quick check:
  `naabu -host target.tld -p 22,80,443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify`
- Root SYN mode (if available):
  `sudo naabu -list hosts.txt -top-ports 100 -scan-type syn -rate 500 -c 25 -timeout 1000 -retries 1 -verify -silent`

Critical correctness rules:
- Use `-scan-type connect` when running without root/privileged raw socket access.
- Always set `-timeout` explicitly; it is in milliseconds.
- Set `-rate` explicitly to avoid unstable or noisy scans.
- Check `/workspace/program/policy.md` first: many bug-bounty programs forbid port scanning or limit it to named hosts. CDN/WAF edges (`-ec`) are never the target's servers.
- Keep port scope tight: prefer explicit important ports or a small `-top-ports` value unless broader coverage is explicitly required.
- Do not spam traffic; start with the smallest useful port set and conservative rate/worker settings.
- Prefer `-verify` before handing ports to follow-up scanners.

Usage rules:
- Long sweeps run in the background with a hard cap and an output file, never polled in a loop: `timeout 900 naabu -list hosts.txt -top-ports 100 ... -o naabu.txt > naabu.log 2>&1 &`, then do other work and read `naabu.txt` once. Split big host lists into batches rather than raising the timeout.
- Keep host discovery behavior explicit (`-Pn` or default discovery).
- Use `-j -o <file>` for automation pipelines.
- Prefer `-p 22,80,443,8080,8443` or `-top-ports 100` before considering larger sweeps.

Failure recovery:
- If privileged socket errors occur, switch to `-scan-type c`.
- If scans are slow or lossy, lower `-rate`, lower `-c`, and tighten `-p`/`-top-ports`.
- If many hosts appear down, compare runs with and without `-Pn`.


## Reading results

- Naabu finds open ports fast; it doesn't identify services. Pipe results to `httpx` (web) and `nmap -sV -p <ports>` (everything else).
- Hosts with many unusual open ports on cloud IPs may be shared infrastructure or honeypots — confirm ownership before testing (`asset_discovery`).
- Use `-exclude-cdn` (`-ec`): on CDN/WAF addresses it then scans only 80 and 443 instead of the whole list. Ports there are the edge's, not the target's server.
- Order: after resolve and live hosts; feed the resolved non-CDN addresses, save under `/workspace/recon/<domain>/ports/`.
- Follow-ups for data services: `exposed_services`.

