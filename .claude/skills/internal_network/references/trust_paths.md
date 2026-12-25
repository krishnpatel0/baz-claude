# internal_network: trust paths

Reference material for the `internal_network` skill, moved out of SKILL.md unchanged.

## Key Vulnerabilities and Trust Paths (continued)
### NFS, Rsync, and Legacy Unix Integration

- Enumerate RPC services, exports, and rsync modules, then test selected access with the actual identity. `showmount` can miss NFSv4-only servers; a closed/filtered port 111 does not rule out NFS on 2049.
- Distinguish export/module advertisement from read/write permissions, UID mapping, root squashing, and execution consequences. A readable rsync module is not automatically a writable filesystem or RCE.
- Inspect authorized backup/configuration locations and Linux integrations with NIS/AD for credentials and trust relationships. Validate the resulting service access rather than assuming Linux root implies domain control.

```bash
timeout 10s rpcinfo -s <authorized-ip>
timeout 10s showmount -e <authorized-ip>
rsync --list-only --contimeout=5 --timeout=5 rsync://<authorized-host>/
```

### Printers, SNMP, and Voice Systems

- Test each management surface independently: web login, VNC/touchscreen, SNMP, and provisioning services can have different authentication controls.
- Start SNMP with a supplied principal and a few system OIDs. Read access does not prove write access; SNMPv3 support alone does not prove encryption. Avoid unrestricted walks because extension OIDs can execute configured commands on read.
- MFP scan-to-folder/LDAP integrations and phone provisioning files may expose service identities. Trace the account to its actual permissions. CUCM HTTP/6970 or known TFTP configuration paths can remain exposed while the web console requires authentication.
- VNC offering `None` is a lead; complete the applicable handshake before claiming access. Configuration changes or destination/passback tests need the applicable authorization and restoration.

```bash
# Set version and credentials in a protected Net-SNMP client configuration.
snmpget -t 2 -r 1 -On <authorized-ip> .1.3.6.1.2.1.1.1.0 .1.3.6.1.2.1.1.5.0
```

### Databases and Existing Service Trust

Identify authentication and query the current identity before claiming database compromise. A reachable listener, Redis `PING`, or successful login is not evidence of sensitive data access or command execution.

For SQL Server:

```sql
SELECT SYSTEM_USER AS login_name, USER_NAME() AS database_user;
SELECT name, provider, data_source, is_data_access_enabled, is_rpc_out_enabled
FROM sys.servers WHERE is_linked = 1;
```

For an in-scope existing link, a small metadata query can establish the remote identity and reachability. Link visibility depends on permissions; data access and RPC-out are separate capabilities. Do not create links or enable `xp_cmdshell` just to discover the topology. A permitted reporting link may cross zones without violating policy.

### Internal Web and Management Planes

Preserve exact HTTP schemes, ports, and Host/SNI names. Build `web-endpoints.txt` from service evidence, including unusual ports; probe every relevant address separately. Prioritize CI/CD, NiFi/Jenkins, monitoring, backup, hypervisors, BMCs, and artifact stores for exposed job/configuration data, stored backend identities, and management actions.

For direct probing from the scanner, validate a nonempty IP/CIDR allowlist, exclusion file, and approved resolver list. The sandbox normally exports proxy variables for Caido; bypass that proxy per command when enforcing destination IP scope and split DNS locally. With a required proxy, enforce scope and resolution at the actual proxy path instead.

```bash
env NO_PROXY='*' no_proxy='*' httpx -proxy '' -fr=false -fhr=false \
  -l web-endpoints.txt -nfs -probe -ip -sc -title -server -td -location \
  -r approved-internal-resolvers.txt -allow scope-addresses.txt -deny excluded-addresses.txt \
  -timeout 10 -retries 1 -rl 10 -t 5 -duc -j -o recon/httpx.jsonl

# Pin both address and Host/SNI; use the approved CA trust.
curl --disable --noproxy '*' --proxy '' --max-redirs 0 \
  --resolve 'app.example.test:8443:192.0.2.10' \
  --connect-timeout 5 --max-time 15 'https://app.example.test:8443/'
```

Review redirects before following them. `-probe` preserves failed httpx probes; custom resolvers prevent its public-DNS defaults from handling corporate names. Check saved configuration as well as CLI flags. Select product-specific Nuclei templates after reviewing methods, redirects, code/headless execution, and callbacks. `ENABLE_CLOUD_UPLOAD` and reporting integrations can send internal results externally; `-ni` excludes OAST-dependent templates and therefore limits coverage.
