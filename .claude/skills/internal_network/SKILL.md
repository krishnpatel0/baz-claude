---
name: internal_network
description: "Internal corporate network testing: host and service discovery, Active Directory infrastructure, file shares, management interfaces, credential exposure, lateral trust paths, segmentation."
---

# Internal Network Penetration Testing

Corporate networks connect employee workstations, domain controllers, file servers, business applications, and management infrastructure. The useful attack paths often cross these roles: a printer exposes a service account, a readable deployment share contains credentials, or a database link reaches a restricted server. Discover the services, identify the principal behind each connection, and prove the access that follows.

Use this skill from an authorized office LAN, corporate VPN, jump host, or internal foothold. Pair with `active_directory` for Kerberos, AD CS, relay, and domain privilege escalation, and `weak_password_detection` for scoped credential testing with lockout controls. Use `nmap`, `naabu`, `httpx`, and `nuclei` for tool details while retaining the scope and coverage constraints below.

## Attack Surface

- **Identity:** AD domain controllers, DNS, LDAP/LDAPS, Kerberos, SMB, AD CS, federation and MFA infrastructure.
- **Workstations and servers:** SMB/RPC, RDP, WinRM, SSH, endpoint management agents, deployment services, local administrator reuse.
- **Shared data:** SMB shares, DFS, NFS, rsync, FTP, backup repositories, scripts, unattended installation files, application connection strings.
- **Business services:** SQL Server and linked servers, PostgreSQL/MySQL, Redis, message queues, intranet apps and nonstandard HTTP ports.
- **Management infrastructure:** vCenter/ESXi, BMC/IPMI, backup consoles, monitoring, Jenkins/NiFi, artifact stores, network-device administration.
- **Office devices:** printers/MFPs, scan-to-folder accounts, VNC control panels, SNMP, VoIP/CUCM, TFTP provisioning.
- **Network boundaries:** employee, server, management, guest/contractor, VPN, and branch-office segments; dual-homed systems and application-mediated connections between them.

## Reconnaissance

### Establish the Actual Network Path

Inspect the scanner's network namespace, especially when the sandbox runs in Docker:

```bash
ip -br address
ip route
ip -6 route
cat /etc/resolv.conf
nmap --iflist
ip route get <authorized-target-ip>
```

- Check one known service before interpreting empty results. Docker subnet overlap, split DNS, VPN routing, NAT, and return paths can make the sandbox see a different network from the operator.
- `NET_RAW`/`NET_ADMIN` do not create reachability, and Docker Desktop does not give the container physical-LAN ARP/ND visibility.
- A TCP SOCKS proxy does not provide UDP, ICMP, broadcast, or arbitrary secondary RPC connections. Nmap's `--proxies` does not proxy port discovery. A relayed SMB session is not a general-purpose tunnel.
- Keep the authorized address ranges, exclusions, source zones, identities, and operational limits with every delegated job. Newly discovered names, referrals, or networks require a scope check before testing.
- Group printers, storage controllers, voice systems, and OT separately from ordinary servers. Use device-specific probes and limits rather than applying server-wide version/script sweeps.

### Find Hosts Without Depending on Ping

- Start with supplied inventories, routes, internal DNS, and directory data. Query the approved resolver for `_ldap._tcp.dc._msdcs.<domain>` and `_kerberos._tcp.<domain>` SRV records; retain A and AAAA answers separately.
- With a domain account, enumerate computer objects and service SPNs. `MSSQLSvc/host:port` and instance-name SPNs reveal SQL services on unusual ports. Preserve those ports; stale SPNs are candidates, and missing SPNs do not prove absence.
- On a directly attached segment, bounded packet capture can reveal ARP/ND, DHCP, LLDP/CDP, mDNS, LLMNR, and NBNS. VPN or container silence does not describe the remote LAN. Responder analyze mode can still start listeners and capture authentication; use packet capture for observation alone.
- Use explicit IPv6 addresses from inventory, DNS, or observed neighbors; do not brute-force a `/64`. Preserve link-local zone identifiers.
- Maintain both authorized targets and observed responsive targets. A silent discovery probe must not erase a supplied asset from the assessment.

## Key Vulnerabilities and Trust Paths

### SMB Shares and Windows Management

```bash
# Protocol and signing negotiation on one server.
nmap -sT -Pn -n -p 445 --script smb-protocols,smb2-security-mode \
  --script-timeout 30s --host-timeout 2m -oA recon/smb-host <authorized-ip>

# Supplied identity; password prompt, bounded runtime, pinned destination.
timeout 30s smbclient -L <server-fqdn> -I <authorized-ip> -U 'DOMAIN/user' -t 5
```

- Check selected shares for deployment scripts, backup/configuration files, connection strings, and service credentials. Share visibility, directory listing, file read, and file write are separate permissions; both share and filesystem ACLs apply.
- Trace exposed credentials to the intended service and effective rights. Successful SMB authentication does not establish local admin, WinRM/RDP logon, or domain privilege.
- Validate write access with an authorized isolated canary and cleanup. Before bulk enumeration, inspect whether the tool recursively reads files, creates test files, or repeatedly authenticates.
- SMB signing support differs from enforcement. A relay hypothesis also needs a suitable source identity, destination protocol protections, current patch state, and a useful relayed action. Use `active_directory` for the specific chain; discovery does not imply permission for poisoning or forced authentication.

### Directory and Identity Infrastructure

```bash
# RootDSE metadata; not directory-wide anonymous enumeration.
timeout 15s ldapsearch -LLL -x -H ldap://<dc-fqdn> -b '' -s base \
  -l 5 -z 1 -o nettimeout=3 '(objectClass=*)' \
  defaultNamingContext namingContexts dnsHostName supportedLDAPVersion

# SQL service discovery with supplied credentials and trusted LDAPS.
timeout 60s ldapsearch -LLL -x -H ldaps://<dc-fqdn> -D '<bind-dn>' -W \
  -b '<base-dn>' -E '!pr=200/noprompt' -l 15 -z 1000 -o nettimeout=3 \
  '(servicePrincipalName=MSSQLSvc/*)' sAMAccountName servicePrincipalName
```

Establish domain names, resolver, time synchronization, bind identity, and transport/session protections before identity testing. LDAP signing, TLS, channel binding, and client policy are distinct. A size/time-limit result is incomplete inventory. Route relevant SPNs, AD CS endpoints, delegation, ACLs, and group relationships into the AD workflow; do not treat a candidate graph edge as proven access.

### Configuration Manager and Deployment Infrastructure

- Find SCCM/ConfigMgr management points with LDAP filter `(objectClass=mSSMSManagementPoint)`, retaining `dNSHostName` and `mSSMSSiteCode`. Correlate `SMS_SITE`, `SMS_DP$`, `SCCMContentLib$`, and `REMINST` shares with observed services. AD publication is optional; confirm stale objects and role indicators.
- Inspect selected deployment scripts/configuration through both SMB and distribution-point HTTP(S), including `/SMS_DP_SMSPKG$/<PackageID>/`. Blocked SMB does not protect HTTP content. Expected package readability is not itself a vulnerability; exposed secrets and resulting access are the finding.
- For authorized PXE testing, inspect media variables and accessible policies without booting a task sequence. Media certificates may enable retrieval of network-access-account, task-sequence, or collection-variable secrets. Check media protection and policy access separately; inspect tool defaults for automatic retrieval or blank-password exploitation.
- Distinguish network-access, domain-join, and task-sequence run-as accounts. Validate a recovered identity's effective rights against its intended service; SCCM association does not establish administrative access.

## Segmentation and Lateral Paths

Record **source zone/vantage, destination address, transport/port, expected policy, observed result, and evidence**.

- Test from the real employee, VPN, guest, or server zone. A management scanner's access does not describe a workstation's access; NAT can change the source seen by the destination.
- Pair negative tests with a reachable control and confirmation that the destination service is listening. Timeouts can come from routing, endpoint firewalls, loss, or stopped services. A TCP reset proves a response, not an application listener.
- Test IPv4/IPv6, transports, and directions separately. Do not extrapolate one blocked port into an entire VLAN boundary.
- Check dual-homed hosts, jump services, database links, backend proxies, and management platforms as application-mediated paths. A second NIC does not itself prove forwarding or exploitable access.
- Represent each chain as `starting identity/vantage → service → weakness → gained capability → next in-scope boundary`. Prove every transition and compare the resulting access with the intended policy.

## Testing Methodology

1. **Establish access** — scope/exclusions, source zone, supplied credentials, sandbox routes, internal resolver, and one known reachable service.
2. **Map the estate** — inventory, DNS/SRV, directory/SPNs, TCP, selected UDP, and explicit IPv6 targets. Keep silent assets in the coverage plan.
3. **Classify services** — domain infrastructure, workstations, shares, databases, management planes, and office devices; preserve unusual ports and vhosts.
4. **Investigate trust** — effective share access, stored service identities, management privileges, existing database links, and cross-zone application paths.
5. **Validate impact** — minimal permitted data read, role query, isolated canary write, or non-persistent identity command for authorized RCE validation. Stop a chain once its agreed impact is demonstrated.
6. **Close coverage** — reconcile every selected target/endpoint with completed results or an explicit gap; retest fixes from the same identity and vantage.

## Validation

- Preserve target/exclusion lists, exact commands, versions, timestamps, source vantage, identities, raw XML/JSONL, relevant responses, process exits, and host timeouts. Protect credential artifacts and redact report examples.
- Distinguish confirmed vulnerability, exposed service, unvalidated hypothesis, completed negative check, and incomplete/unassessed coverage.
- For a CVE, establish affected build/configuration and reachable functionality, accounting for vendor backports. A banner match is not exploitation evidence.
- For a finding, show the exact action/data/privilege obtained and the control that breaks the path. Group shared root causes without losing per-host evidence.

## False Positives

- Ping failure or an empty interrupted scan interpreted as no hosts/services.
- Nmap `-Pn` host-up counts interpreted as responses; successful process exit interpreted as complete per-host coverage.
- UDP `open|filtered` interpreted as a confirmed service.
- Share/export names interpreted as file access, or authentication success interpreted as administrative rights.
- Anonymous LDAP RootDSE interpreted as anonymous directory access.
- Signing support interpreted as enforcement; an unchecked relay prerequisite interpreted as a working chain.
- Stale DNS/SPNs, wrong split-DNS answers, or Docker route overlap attributed to the target network.
- Intended service trust or unknown policy labeled a segmentation bypass.

## Tooling

- **Nmap / Naabu:** host, port, service, and selected protocol checks. Keep address families, scan type, rate, retries, and completion explicit.
- **ProjectDiscovery httpx / curl / OpenSSL / Nuclei:** HTTP/TLS and selected product checks. Verify which `httpx` executable is running; the Python CLI is a different tool.
- **dig / ip / ncat / tcpdump:** internal DNS, routing, connection controls, and bounded packet observation.
- **smbclient / ldapsearch / NetExec:** Windows service and identity-aware enumeration; inspect module side effects before broad use.
- **snmpget / rpcinfo / showmount / rsync:** network devices and Unix file/service exposure.
- **Impacket / netexec / certipy-ad / bloodhound-python:** follow confirmed identity leads with `active_directory`.

Check tools in the actual sandbox and install only what the selected branch needs. Kali packages include `smbclient`, `ldap-utils`, `netexec`, `snmp`, `nfs-common`, `rpcbind`, `rsync`, and `tcpdump`. Use `terminal` for scans (background mode for long ones), and read their log files for the result.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/reconnaissance.md`:

- `references/reconnaissance.md` — the rest of "Reconnaissance": Staged Port Discovery; Service Identification.
- `references/trust_paths.md` — the rest of "Key Vulnerabilities and Trust Paths": NFS, Rsync, and Legacy Unix Integration; Printers, SNMP, and Voice Systems; Databases and Existing Service Trust; Internal Web and Management Planes.
