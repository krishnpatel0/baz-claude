# internal_network: reconnaissance

Reference material for the `internal_network` skill, moved out of SKILL.md unchanged.

## Reconnaissance (continued)
### Staged Port Discovery

Prepare numeric target and exclusion files, create a restricted `recon/` directory, and use a separate output prefix per phase and source vantage. These example rates are starting points for ordinary IT hosts; account for aggregate traffic across parallel jobs.

```bash
# Offline expansion: numeric inputs and -n prevent DNS lookups.
nmap -sL -n -iL scope-v4.txt --excludefile excluded-v4.txt -oN recon/targets-v4.txt

# Routed discovery; local Ethernet normally uses ARP instead.
sudo nmap -sn -n -PE -PS22,80,443,445,3389 -PA80,443 \
  -iL scope-v4.txt --excludefile excluded-v4.txt \
  --max-rate 100 --host-timeout 60s --reason -oA recon/discovery-v4

# TCP coverage, including selected assets that did not answer discovery.
nmap -sT -Pn -n --top-ports 1000 \
  -iL selected-v4.txt --excludefile excluded-v4.txt \
  --max-rate 100 --host-timeout 3m --reason -oA recon/tcp-initial-v4

# UDP gets its own pass; select ports by host role.
sudo nmap -sU -Pn -n -p 53,111,123,161,500,623,1434,4500 \
  -iL selected-v4.txt --excludefile excluded-v4.txt \
  --max-rate 20 --host-timeout 3m --reason -oA recon/udp-selected-v4

# Explicit IPv6 targets, independently of IPv4 results.
nmap -6 -sT -Pn -n --top-ports 100 \
  -iL selected-v6.txt --excludefile excluded-v6.txt \
  --max-rate 50 --host-timeout 3m --reason -oA recon/tcp-initial-v6
```

Use `-sS` where raw-packet scanning is supported. Custom discovery probes replace defaults. `-Pn` assumes hosts are up; that host-up count is not a response. UDP `open|filtered` needs a protocol query or selected version probe before claiming a listener.

For full TCP coverage, replace `--top-ports` with `-p 1-65535` **and recalculate deadlines or split into completed port batches**. At 100 probes/second, one host needs at least 656 seconds before retries; the three-minute example cannot finish. Investigate early results while the remaining coverage runs.

For larger TCP inventories:

```bash
naabu -l selected-v4.txt -ef excluded-v4.txt -iv 4 -s c \
  -p 22,80,443,445,3389,5985,5986 -rate 100 -j -o recon/naabu-v4.jsonl
```

Choose ports deliberately. Naabu's positive-only output is not a record of completed negative checks; an interrupted empty file proves nothing. Verify installed timeout/retry controls; streaming mode disables verification/retry features, and passive InternetDB results do not establish internal coverage.

### Service Identification

```bash
nmap -sT -Pn -n -sV --version-light -p <observed-ports-for-this-host> \
  --host-timeout 3m --reason -oA recon/services-host <authorized-ip>
```

- Preserve `(address, transport, port, hostname, source vantage, time)`. Do not merge all hosts' discovered ports into an unexplained cross-product or lose nonstandard ports in an IP-only list.
- Inspect unmatched fingerprints before dropping an `unknown` service; a light probe may capture HTTP without recognizing it. Nmap `service method="table"` is a port-number guess, not protocol identification.
- Parse Nmap XML and Naabu/httpx JSONL. Account for `scaninfo` and grouped `extraports` states as well as individual ports. Preserve closed/filtered evidence; `--open` hides it and changes Nmap's rate-limit handling.
- Nmap host timeouts can discard the host's port table. Check exit status, XML completion, per-host `timedout` attributes/results, and stderr; process success alone does not prove every host completed.
- Choose named NSE scripts after checking their behavior. `-A`, `-sC`, `--script vuln`, and a broad `safe` category are not substitutes for selecting the relevant checks. Version/NSE activity is not fully bounded by the port-scan rate cap.
