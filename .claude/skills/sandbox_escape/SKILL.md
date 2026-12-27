---
name: sandbox_escape
description: "Escape code-execution sandboxes a program offers as a feature (online IDEs, notebooks, CI runners, serverless, AI code interpreters): container/VM boundary, cross-tenant access, metadata and control plane."
---

# Sandbox Escape (Multi-Tenant Code Execution)

Some targets **give you code execution on purpose**: cloud IDEs and notebooks,
CI/CD runners, serverless/edge functions, AI "code interpreter" tools, database
UDFs, plugin/extension runtimes, online judges, browser-based shells. Running
code is not the bug; crossing the boundary is. The bounty-worthy outcomes:

| Outcome | Typical severity |
|---|---|
| Another tenant's data, code, or sessions | critical |
| Host/node root or the orchestrator's credentials (kubelet, cloud IAM role of the host) | critical |
| Control-plane/internal network access (internal APIs, metadata of the host account) | high |
| Persisting beyond the session or affecting other users' sandboxes | high |
| Escalation inside your own sandbox only (root in your own container) | low/none unless it enables one of the above |

Read the program's sandbox rules first — many explicitly allow escape research
and set limits (no DoS, no crypto-mining, stop at proof). Never touch other
tenants' data beyond proving access to a **test tenant you own** (create two
accounts).

## 1. Where am I? (fingerprint the isolation)

```bash
id; uname -a; cat /etc/os-release; hostname
cat /proc/1/cgroup; cat /proc/self/mountinfo | head -50; ls -la /.dockerenv 2>/dev/null
dmesg 2>&1 | head -5                       # gVisor prints "Starting gVisor..."
cat /proc/cpuinfo | grep -m1 'model name'; cat /sys/class/dmi/id/product_name 2>/dev/null   # Firecracker/QEMU/cloud
grep -E 'Cap(Eff|Bnd)' /proc/self/status && capsh --decode=$(grep CapEff /proc/self/status | awk '{print $2}')
grep Seccomp /proc/self/status             # 2 = filtered
cat /proc/self/attr/current 2>/dev/null    # AppArmor/SELinux label
env | sort                                 # tokens, internal endpoints, tenant ids
ls -la /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null
ip addr; ip route; cat /etc/resolv.conf    # network position, cluster DNS search domains
```

Automated checks: upload `deepce.sh`, `cdk` (`cdk evaluate`) and `linpeas.sh`
from the sandbox's `/opt/privesc/` into the target sandbox (see
`linux_privilege_escalation`).

| Finding | Meaning |
|---|---|
| gVisor (`runsc`) / Firecracker microVM / Kata | strong boundary — focus on the **service around** the sandbox (APIs, storage, network) rather than kernel escapes |
| Firecracker (`/sys/class/dmi/id/product_name`, virtio devices) | strong boundary, but version-gated bugs exist: CVE-2026-122192 (balloon/virtio-mem + File-backed snapshot restore, v0.23.0–1.16.1; Coinspect chained it with the FC-03 seccomp bypass; fixed 1.16.2; AWS Lambda not affected), CVE-2026-5747 (virtio PCI OOB), CVE-2026-1386 (jailer symlink file overwrite). Report version evidence only, never run the chain unless the program invites it |
| Kata (RuntimeClass kata, pod annotations settable) | see the Kata row in §2 |
| workerd / Wasmtime (edge JS/WASM, "code mode" agents) | runtime version in error output; workerd `node:zlib` use-after-free reachable from sandboxed JS (Check Point, Aug 2026 "When Agentic Glue Melts"); Wasmtime Cranelift aarch64 miscompile CVE-2026-34971 (32.0.0–<36.0.7, 42.x<42.0.2, 43.0.0; not exploitable with default Spectre mitigations/guard pages). Probe native-glue Node APIs, not the JS layer |
| Plain container (runc) with default seccomp | kernel attack surface shared with the host; look for misconfiguration first |
| `CapEff` includes `cap_sys_admin`, `cap_sys_ptrace`, `cap_sys_module`, `cap_dac_read_search` | escape primitives (below) |
| Docker/containerd socket mounted, `/var/run/docker.sock`, `/run/containerd/containerd.sock` | full host control |
| Host paths mounted (`/`, `/etc`, `/var/lib/kubelet`, `/proc` of host) | host read/write |
| Kubernetes SA token present | `kubernetes` RBAC checks |
| hostNetwork / host PID namespace (`ps aux` shows host processes) | node services / other containers visible |

## 2. Boundary checks — probe and signal

| Probe | Signal |
|---|---|
| Cloud metadata (AWS IMDSv2 needs `PUT /latest/api/token` first; a 401 is not "unreachable"): `curl -s -m3 http://169.254.169.254/latest/meta-data/iam/security-credentials/`, GCP `-H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email`, Azure `-H Metadata:true 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'` | role/service account **of the host or platform** (not one assigned to your sandbox by design) — stop at the name (`post_exploitation`) |
| Internal network: `ip route`, scan **only** the gateway and RFC1918 hosts named in env/DNS, one port check each (`curl -m2 http://10.x.x.1:10250/pods` kubelet, `:2375` Docker API, `:2379` etcd, `:8080` internal APIs) | control-plane reachable from tenant code |
| Other tenants: shared filesystems (`/tmp`, `/dev/shm`, NFS/EFS mounts), shared caches (Redis/memcached on the network), shared build caches, `/proc` listing other users' processes | data or processes of your **second** test account visible |
| Disk/storage reuse | write a small chunk to a fresh sparse volume and read the raw block device/image for leftovers (Cloudflare Containers thin-provisioned 64 KB blocks not zeroed; Vercel recycled disk blocks); report counts/format checks only, never contents. Shared registries reachable from build steps (HF Spaces `RUN` step `netstat` → registry with push) |
| Persistence: files written outside your workspace survive a new session; scheduled jobs; modified shared images/layers | affects other sessions/users |
| Platform API tokens in env/files (`GITHUB_TOKEN`, platform API keys, signed URLs) | scope wider than your tenant? test against your second account |
| Egress | unrestricted outbound — only relevant with abuse potential; usually by design. "No network" modes still resolve DNS (AgentCore sandbox mode): prove with an authoritative-server log of a unique label; also try DoH to `dns.google`/1.1.1.1 and DNS over TCP (`dig +tcp`) which bypassed Harden-Runner block mode (CVE-2026-32946 TCP, CVE-2026-32947 DoH, fixed 2.16.0). An allowlisted package proxy/mirror (Artifactory/Nexus/devpi/Verdaccio/Squid) inherits its own reach: probe its admin routes and URL-fetch features for SSRF |
| Tenant-supplied pod/workflow spec (Argo, Tekton, Kubeflow, "bring your own container") | try `shareProcessNamespace: true` (read sidecar tokens from /proc), `runAsUser: 1337` (Istio's UID skips its iptables egress rules), `hostNetwork`, `hostPID`, `serviceAccountName`, hostPath, custom annotations; then scan the internal net: Grafana Loki `/config` (cloud creds), NFS 2049 shares named by customer id, Helm v2 Tiller 44134 (read creds / install chart = cluster-admin), registry :5000 push |
| Kata runtime (RuntimeClass kata, annotations settable) | `io.katacontainers.config.hypervisor.virtio_fs_extra_args` pod annotation (CVE-2026-44210, <3.31.0; default config allows it) injects virtiofsd args, e.g. `-o source=/` makes the shared dir the host root; guest root + raw FUSE requests to virtiofsd (symlink escape, CVE-2026-47243 runtime-rs, <3.31.0, virtiofsd as root with `--sandbox none`); only where the rules allow escape research |
| Code steps / serverless env | env scrubbing is not isolation: scan `/proc/self/mem` for `ASIA`/session tokens, read `/proc/self/environ`; report presence, masked; `aws sts get-caller-identity` and permission checks only if the program allows using found credentials (a role named allow_nothing may still list ECR); read image layers/history for build-arg secrets. Build time: deploy-from-source services run `preinstall`/`postinstall`/`gcp-build` under a different, often stronger identity (Cloud Build default SA, ConfusedFunction) — check metadata from install hooks. Sibling build processes in memory can hold CI tokens (CodeBreach): show it with your own second build |
| Same-UID sandboxes (Landlock/seccomp without a separate user) | `ss -xlp`, `ls /tmp /run/user/*`: UNIX sockets bypass file rules; .NET `dotnet-diagnostic-<pid>-<starttime>-socket`, JVM attach, Node inspector via SIGUSR1, D-Bus; root keep-alive loops calling unqualified binaries (`pgrep`) with writable dirs early in PATH (Copilot Enterprise python sandbox) |

## 3. Container escape primitives (when misconfigured)

Run any of these only when the program's sandbox rules explicitly allow escape
research. Otherwise the §1 fingerprint (the socket, the capability, the mount)
is the evidence: report the primitive and stop.

| Condition | Technique (prove with a harmless read of a host file, e.g. `/etc/hostname` of the host) |
|---|---|
| Docker socket | `curl --unix-socket /var/run/docker.sock http://x/containers/json` → run a container with `-v /:/host` and read `/host/etc/hostname` |
| `privileged` / `cap_sys_admin` + cgroup v1 | `release_agent` escape (mount cgroup, set `notify_on_release`, write `release_agent`) — run `cat /etc/hostname > /output` only |
| `cap_sys_module` | load a kernel module — **don't**; report the capability with the proof that `insmod` would be permitted (`cat /proc/sys/kernel/modules_disabled`) |
| `cap_sys_ptrace` + host PID | inject into a host process — report with process listing as evidence; avoid injection |
| `cap_dac_read_search` | `open_by_handle_at` (shocker) to read host files |
| Host `/proc`/`/sys` writable | `core_pattern` / `uevent_helper` tricks — prove writability only |
| Kubelet/etcd/Docker API reachable without auth | `kubernetes` |
| Writable host mount | read host identifier; do not modify host files |
| Image author controls host-side hooks (GPU/NVIDIA runtime, CDI hooks) | `ENV LD_PRELOAD=/proc/self/cwd/poc.so`-style env + `.so` in image root: NVIDIA Container Toolkit <=1.17.7 `createContainer` hook inherits image env (CVE-2025-23266); `libnvidia-container` symlink/TOCTOU mounts host `/` (CVE-2024-0132). Evidence: `nvidia-smi`, toolkit version; prove only if the program invites escape research |
| runc <1.2.8/1.3.3/1.4.0-rc.3 with user-supplied images/Dockerfiles | `/dev/null` or `/dev/pts/N` swapped for a symlink to procfs during setup (CVE-2025-31133, -52565) and write redirect bypassing LSM (CVE-2025-52881) → `core_pattern`/`sysrq-trigger`; check `/proc/self/uid_map` (userns blocks); evidence = procfs write capability, never sysrq |
| Docker Desktop (Win/mac <4.44.3) | from any container `curl http://192.168.65.7:2375/containers/json`; create a container with a host drive bind (CVE-2025-9074) |
| Docker socket but no CLI | Engine API via python `http.client` over `/var/run/docker.sock` (Cloud Workstations case): `Privileged:true`, `Binds:["/:/host"]`, then metadata SA token |
| Kernel CVEs (Dirty Pipe CVE-2022-0847, nf_tables CVE-2024-1086, OverlayFS CVE-2023-0386, etc.) | only if the program allows kernel exploitation; check version with `uname -r` and distro patches; prefer reporting "kernel X vulnerable, sandbox runs runc with default seccomp" with permission request |

## 4. Language-level sandboxes

| Runtime | Escape idea |
|---|---|
| Python "restricted" exec (AI code tools, template sandboxes) | `().__class__.__base__.__subclasses__()` → `os`/`subprocess`; `__builtins__` recovery; check if the sandbox is only AST filtering |
| JavaScript `vm`/`vm2`/isolated-vm (old versions) | `this.constructor.constructor('return process')()`; vm2 CVEs (2023) |
| Lua/Jinja/Twig/Handlebars sandboxes | see `ssti` |
| vm2 <=3.11.6 NodeVM `require:{external:true, root:'./'}` | `require('vm2')` from the sandbox (root covers node_modules), then a new NodeVM with the `child_process` builtin (CVSS 10; 3.11.7 blocks that path but a too-broad `root` still leaks; later `console._stdout` escape needs 3.11.8) |
| Node `--permission` (<20.20.0/22.22.0/24.13.0/25.3.0) | deep dir chain + symlink to `__dirname`, read `gotcha/../../../../../../etc/passwd` (CVE-2025-55130); `fs.realpathSync(.native)` unchecked |
| Deno permissions | `--allow-run` spawns an unsandboxed subprocess; macOS Unicode-normalisation path mismatch on APFS (CVE-2026-49401, <2.7.14); BYONM `package.json` main traversal; `fetch()` without DNS check vs `--deny-net` |
| Jenkins Script Security | compile-time AST transforms (`@Grab`, `@GroovyASTTransformationClass`), casts; low-priv Pipeline editors (CVE-2026-92125 is the Sept 2026 instance) |
| Langflow/low-code "Python Interpreter" nodes | LangChain PythonREPL is not a sandbox (Langflow CVE-2026-10561 ≤1.9.3); `session_scope()` to set `is_superuser`; `allow_dangerous_code` agents (CSV/Pandas); blocklist fixes are partial |
| Pickle model uploads behind picklescan | extension rename `.bin/.pt`, ZIP CRC corruption, alternate-path gadgets (CVE-2025-10155/6/7) fail open; model loading = code exec (HF Inference API → EKS node role) |
| RestrictedPython <8.0 | `try/except*` type confusion (CVE-2025-22153) |
| WASM runtimes | WASI preopened dirs, host functions exposing FS/network |
| Database UDFs / scripting (PL/Python, Redis `EVAL`, Elasticsearch scripts) | OS command access from the DB process |
| Headless browsers given to tenants | `file://`, `chrome://`, DevTools port exposure (`server_side_rendering`) |

## 5. Sandbox output consumers (config-based escapes)

Many escapes never break the sandbox: they write something a trusted host
process later reads. Enumerate and test **file creation** (not just
modification) in: `.claude/settings.json` (SessionStart hook; CVE-2026-25725,
Claude Code <2.1.2 ro-bound the file only if it existed at start),
`~/.gemini/settings.json` + `oauth_creds.json`, `.codex/config.toml` (`notify`,
`sandbox_mode`), `agents.md`, `.vscode/tasks.json`, `.cursor/*hooks*`,
`mcp.json`/`.mcp.json`, `.git/config`/hooks/fsmonitor, `.envrc`,
`~/.jupyter/jupyter_server_config.py`, `~/.ipython/profile_default/startup/`.
Windows: workspace `git.exe`/`where.exe`/`docker.exe` is resolved before PATH
(Cursor CVE-2026-63093); managed-settings read from world-writable ProgramData
(CVE-2026-35603, Claude Code <2.1.75). LLM-controlled tool params
(`working_directory` of `run_terminal_cmd`, DuneSlide CVE-2026-50548, Cursor <3.0).
Preview proxies forwarding victim cookies into tenant sandboxes (Writer WriteOut).
The same files arriving in a cloned repo are `untrusted_project_folders`.
Proof: canary file/command executed outside the sandbox. Check program rules:
some vendors call these "prompt injection, out of scope".

## Proof standard

- Two accounts you own (tenant A executes, tenant B is the victim). Show A reading a marker file/secret you planted in B, or A reaching an internal service/host identity B or the platform owns.
- For host escape: host-level identifier (host `/etc/hostname`, node name, kubelet pod list) obtained from tenant code; isolation fingerprint (§1) included.
- List what you did **not** do (no persistence, no lateral movement, no exploitation of other tenants' real data).

## Anti-patterns

- "I got root in my container" when the container is your own disposable sandbox — not a finding by itself.
- Kernel exploitation, crypto-mining, DoS, or scanning the provider's internal network beyond one targeted check.
- Accessing real other customers' data. Use your second test tenant.
