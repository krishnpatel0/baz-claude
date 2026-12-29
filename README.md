# Baz for Claude Code

**Baz** (बाज़, *falcon*) turns [Claude Code](https://code.claude.com) into a bug bounty hunting team. A lead agent plans the hunt, sends out hunters side by side, has every finding checked by an independent reviewer, and leaves you reports with screenshots and a script.

![License](https://img.shields.io/badge/license-Apache%202.0-3b82f6?style=flat-square) ![Python](https://img.shields.io/badge/python-3.12+-f97316?style=flat-square) ![Sandbox](https://img.shields.io/badge/sandbox-Kali%20%2B%20Docker-0f172a?style=flat-square) ![Skills](https://img.shields.io/badge/skills-185-f59e0b?style=flat-square)

- **No extra AI key.** It runs on your Claude plan.
- **186 skills** that agents load when they need them, from IDOR and OAuth to smart contracts.
- **A Kali sandbox** in Docker, with a real browser and the Caido proxy, for the testing itself.
- **Pause and go on.** Close the window and wake the same agents later, with what they know.

> [!IMPORTANT]
> Only test what you are authorised to test. Read the program's rules first: some forbid automated testing altogether.

## How a hunt works

```mermaid
flowchart LR
    You([You: /hunt target]) --> Lead[Lead agent]
    Lead --> Recon[Recon and dorks] & Accounts[Test accounts] & Hunters[Hunters]
    Recon & Accounts & Hunters <--> Board[(Shared board)]
    Hunters --> Finding[Finding filed] --> Reviewer[Independent reviewer]
    Reviewer --> Report([Report, pictures, script])
    Reviewer -. sent back or withdrawn .-> Lead
```

1. **Scope.** A program page, domain, URL, IP or source folder. For a program page the scope is imported.
2. **Recon.** Subdomains, live hosts, JavaScript, URL history, dorks, hidden endpoints.
3. **Hunt.** Hunters each take a feature, a host or an idea, and share leads on a board. The skills guide them; they are free to follow what looks odd.
4. **Prove.** A bug is reproduced, photographed step by step and pushed to its real impact.
5. **Review.** A reviewer with a fresh eye repeats it from the report alone and suggests a severity.

You can write to the lead at any time, for example "send two hunters at the export feature".

## Install

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/), [uv](https://docs.astral.sh/uv/), Git, a Claude plan and about 30 GB of free disk. It is developed on Windows 11; macOS and Linux are untested.

**1. Get the code**

```powershell
git clone https://github.com/krishnpatel0/baz-claude
cd baz-claude
```

**2. Build the tools image** (once; it takes a long time)

```powershell
docker build -t baz-sandbox:dev -f sandbox/base/containers/Dockerfile sandbox/base
```

The second, small image with the hunt's browser builds itself on the first hunt.

**3. Add Claude Code.** `claude.cmd` uses its own copy in `bin\`, so the version stays fixed. [Install Claude Code](https://code.claude.com/docs/en/setup), then copy it in:

```powershell
mkdir bin
copy (Get-Command claude.exe).Source bin\claude.exe
```

**4. Start it**

```powershell
.\claude
```

The first time, sign in and say yes to trusting the folder and its `baz` tools. On macOS or Linux, run `claude` in the folder instead. In the Claude desktop app, open the folder in the Code tab.

## Use another provider's key

`.\claude api` starts Claude Code on a Claude-compatible API instead of your Claude login; `.\claude api resume` reopens a hunt on it.

1. Copy `.claude\api.example.json` to `.claude\api.json`. Set the address (without `/v1`) and the provider's name for each model: `model` is the lead; under `modelOverrides`, `claude-opus-5` is the hunters and `claude-opus-5-6` the reviewer.
2. In `~/.baz/cli-config.json`, under `env`, set `GATEWAY_API_KEY` and `GATEWAY_RPM` (requests per minute, 30 if unset).

Before each request a hook waits for a free slot, shared by all agents and open hunts. It uses three quarters of the limit, because retries and context summaries are not all visible to it. The provider sees everything the agents send, so check that a program allows that first.

## Commands

**In the chat**

| Type | What happens |
|---|---|
| `/hunt https://app.example.com` | Hunt on a site, domain (`*.example.com`) or IP |
| `/hunt https://hackerone.com/example focus on billing` | Import a HackerOne, Bugcrowd, Intigriti or YesWeHack program, with a focus |
| `/hunt https://example.com/security` | A company's own bug bounty page |
| `pause` | Stop the agents and save where each one was |
| `continue` | Wake the same agents in this chat |
| `/model` | Change the lead's model |

**In the terminal**

| Run | What happens |
|---|---|
| `.\claude` | A new chat. Start every new hunt in one |
| `.\claude resume` | Reopen the hunt you opened last and wake its agents |
| `.\claude resume <hunt name>` | The same for another hunt |
| `dir hunts` | The names of your hunts |

Agents can only be woken in their own chat, so use `resume` rather than `/hunt` to go on with a hunt. On macOS or Linux: `claude --resume $(uv run python -m baz.hunt)`.

**Permissions.** Claude Code's auto mode suits hunts. It may stop an agent from deleting test data; you can add an exception for your own test accounts in `/permissions`, Auto mode tab.

## What you get

```text
hunts/<name>/
├── findings/vuln-0001-<title>/
│   ├── report.md        steps, impact, severity, attachments
│   ├── *.png            a picture for the steps that matter
│   ├── *.py, *.sh       the script shown in the report, if one was used
│   └── records.json     the records as a file, personal values of real people masked
├── recon/               subdomains, hosts, URLs, dork results
├── task.md              what you asked for
└── board.db             leads, surfaces and facts the agents shared
```

`hunts/` is in `.gitignore`. Keep it that way: reports hold data and logins that must not become public.

## Settings (all optional)

Keys and mailboxes go in `~/.baz/cli-config.json`, outside this folder, or in environment variables of the same name:

```json
{
  "env": {
    "H1_API_USERNAME": "...",
    "H1_API_TOKEN": "...",
    "BAZ_RESEARCH_EMAIL": "...",
    "BAZ_RESEARCH_EMAIL_APP_PASSWORD": "..."
  }
}
```

| Setting | For |
|---|---|
| `H1_API_USERNAME`, `H1_API_TOKEN` | HackerOne scope, private programs included |
| `BUGCROWD_USERNAME`, `BUGCROWD_SESSION` | Bugcrowd scope |
| `INTIGRITI_USERNAME`, `INTIGRITI_API_TOKEN` | Intigriti scope |
| `YESWEHACK_USERNAME`, `YESWEHACK_TOKEN` | YesWeHack scope |
| `BAZ_RESEARCH_EMAIL`, `BAZ_RESEARCH_EMAIL_APP_PASSWORD` | A Gmail address for sign-ups; agents read codes and links from it. Use one made for testing |
| `BAZ_MAIL_USER`, `BAZ_MAIL_APP_PASSWORD`, `BAZ_MAIL_IMAP_HOST` | A second mailbox |
| `SHODAN_API_KEY`, `EXA_API_KEY` | Shodan, and a further search engine for dorks |
| `BAZ_GOOGLE_PLAY_EMAIL`, `BAZ_GOOGLE_PLAY_AAS_TOKEN` | Downloading Android apps |

**Models.** Hunters and the reviewer run on the model named in `.claude/agents/hunter.md` and `reviewer.md` (`model:`). The reviewer has the stronger one, with high effort, because it decides what goes out. The lead runs on your own default model (`/model`), with high effort (`effortLevel` in `.claude/settings.json`). `sonnet` makes your plan last longer.

**Report library.** `search_reports` and `search_payloads` read a library of disclosed reports in `~/.baz/knowledge`. It is not part of this repo: build it with `uv run baz knowledge build` in [Baz](https://github.com/krishnpatel0/baz). Hunts work without it.

Two things are set for this folder only:

- **Long chats are summarised** at about 215,000 tokens for the lead (`CLAUDE_CODE_AUTO_COMPACT_WINDOW` in `claude.cmd`) and 200,000 for a hunter (`autoCompactWindow` in `.claude/agents/hunter.md`). It happens about 33,000 below the number you set. Lower uses fewer tokens, higher remembers more detail.
- **Skills that have nothing to do with hunting are hidden** from Claude (`skillOverrides` in `.claude/settings.json`), because the list has a size limit and ours were being cut. You can still type them. Put your own personal ones in `.claude/settings.local.json`.

## The sandbox

| Image | Built from | Holds |
|---|---|---|
| `baz-sandbox:dev` | `sandbox/base` | Kali with the testing tools: subfinder, httpx, katana, nuclei, naabu, nmap, ffuf, sqlmap, Arjun, jwt_tool, interactsh, trufflehog, gitleaks, opengrep, trivy, Foundry, wordlists, Caido |
| `baz-claude:dev` | `sandbox` | The image above plus the hunt's browser windows |

Every hunt gets its own container, which ends with the chat. `/workspace` is the hunt's folder on your computer, and browser logins are kept in a Docker volume, so both survive. Web traffic goes through Caido, which lets agents find a captured request, change it and send it again.

When a site shows a CAPTCHA or wants a code, the agent opens its browser window on your screen, you do that step, and it goes on.

Check the tools inside the image:

```powershell
docker run --rm --entrypoint bash -v "${PWD}/sandbox/base/containers:/c:ro" baz-sandbox:dev -lc "bash /c/verify-tools.sh"
```

## The tools Claude gets

They speak MCP over stdin/stdout (`baz/server.py`, started through `.mcp.json`).

| Tool | What it does |
|---|---|
| `hunt`, `leads` | Start or resume a hunt; the board all agents share |
| `terminal` | Commands in the Kali sandbox |
| `browser_exec`, `browser_photo`, `browser_close` | Drive a real Chromium, photograph its window for a report |
| `browser_window`, `own_browser_login` | Hand the browser to you, or take over a login you made in your own |
| `proxy_history`, `proxy_view`, `proxy_replay` | Read, change and resend captured requests |
| `dork_search`, `dork_sweep` | Search engines, code search and URL archives |
| `tech_detect`, `cve_lookup` | Software versions and the CVEs that fit them |
| `search_reports`, `read_report`, `search_payloads` | The library of disclosed reports and payloads |
| `test_accounts`, `read_mail` | Test accounts kept across hunts, sign-up mails and codes |
| `file_finding`, `update_finding`, `list_findings` | Reports |

## Skills (186)

Each one is a folder in `.claude/skills/` with a `SKILL.md`: what to look for, how to test it, payloads, and what does not count as a bug. Agents load the ones that fit. To add your own, add a folder.

<details>
<summary><b>All skills by topic</b></summary>

| Topic | Skills |
|---|---|
| **Hunting method** (11) | `hunt`, `creative_hunting`, `zero_day_hunting`, `advanced_techniques`, `exploit_chaining`, `disclosed_patterns`, `counterevidence`, `semantic_confusion`, `blind_oob_exploitation`, `post_exploitation`, `hypothesis` |
| **Accounts and reports** (7) | `account_setup`, `filing_and_evidence`, `finding_review`, `severity_calibration`, `poc_engineering`, `fix_verification`, `secret_validation` |
| **Recon and dorks** (15) | `asset_discovery`, `asset_acquisition`, `osint_org`, `shodan`, `search_dorks`, `dork_library`, `hidden_surface`, `forbidden_and_hidden`, `javascript_analysis`, `parameter_discovery`, `vhost_and_visual_recon`, `origin_and_waf`, `version_hunting`, `version_1day`, `infrastructure_lifecycle` |
| **Access control and identity** (15) | `idor`, `broken_function_level_authorization`, `api_authz_matrices`, `account_takeover`, `authentication_jwt`, `oauth`, `saml`, `mfa_bypass`, `webauthn_passkeys`, `session_management`, `team_and_invitation_flows`, `weak_password_detection`, `rate_limit_bypass`, `mass_assignment`, `auth0` |
| **Injection and code execution** (18) | `sql_injection`, `nosql_injection`, `orm_leak`, `ldap_injection`, `query_language_injection`, `ssti`, `rce`, `argument_injection`, `jndi_injection`, `esi_ssi_injection`, `insecure_deserialization`, `deserialization_gadgets`, `xxe`, `path_traversal_lfi_rfi`, `insecure_file_uploads`, `prototype_pollution`, `type_juggling`, `memory_corruption` |
| **Browser side** (15) | `xss`, `csrf`, `csp_bypass`, `css_injection`, `dangling_markup`, `html_and_email_injection`, `markup_rendering`, `clickjacking`, `cors_misconfiguration`, `open_redirect`, `client_side_path_traversal`, `postmessage_and_window_attacks`, `xs_leaks`, `browser_security`, `chrome_devtools` |
| **Server, proxy and protocol** (13) | `ssrf`, `dns_rebinding`, `server_side_rendering`, `header_injection`, `parameter_pollution`, `proxy_path_confusion`, `cache_poisoning`, `http_request_smuggling`, `http2_desync`, `websocket`, `webhooks`, `waf_bypass`, `application_dos` |
| **APIs and logic** (11) | `api_spec_testing`, `graphql`, `graphql_security`, `grpc`, `business_logic`, `race_conditions`, `import_export_features`, `unsafe_api_consumption`, `information_disclosure`, `cryptographic_failures`, `insecure_randomness` |
| **Frameworks and products** (17) | `aspnet`, `django`, `express`, `fastapi`, `laravel`, `nestjs`, `nextjs`, `rails`, `springboot`, `wordpress`, `salesforce`, `firebase`, `supabase`, `data_platforms`, `grafana_prometheus`, `microsoft_onprem`, `product_exploits` |
| **Cloud, network and supply chain** (15) | `aws`, `azure`, `gcp`, `kubernetes`, `sandbox_escape`, `ci_cd_pipelines`, `npx_confusion`, `dependency_cve_scanning`, `subdomain_takeover`, `subdomain_takeover_verification`, `exposed_services`, `internal_network`, `active_directory`, `linux_privilege_escalation`, `windows_privilege_escalation` |
| **AI applications** (3) | `llm_applications`, `llm_prompt_injection`, `agentic_system_security` |
| **Mobile, desktop, devices** (7) | `android_apps`, `browser_extensions`, `desktop_applications`, `electron_desktop_apps`, `untrusted_project_folders`, `iot_firmware`, `reverse_engineering` |
| **Source code** (5) | `source_aware_whitebox`, `source_aware_discovery`, `source_aware_sast`, `diff_review`, `opengrep` |
| **Web3** (23) | `smart_contract_audit`, `solidity_vulnerabilities`, `access_control_initialization`, `account_abstraction_wallets`, `amm_dex_math`, `cosmwasm_cosmos`, `cross_chain_bridges`, `defi_exploits`, `governance_attacks`, `l2_rollups`, `lending_liquidation`, `mev_frontrunning_dos`, `move_contracts`, `oracle_manipulation`, `reentrancy`, `signature_replay`, `solana_programs`, `staking_restaking`, `token_integration`, `upgradeable_proxies`, `vault_share_accounting`, `web3_offchain`, `zk_circuits` |
| **Tool guides** (11) | `sandbox_toolbox`, `ffuf`, `httpx`, `hurl`, `katana`, `naabu`, `nmap`, `nuclei`, `python`, `sqlmap`, `subfinder` |

</details>

## Where things are

| Path | What |
|---|---|
| `CLAUDE.md` | How Claude leads a hunt |
| `.claude/skills/hunt/` | The hunting playbook |
| `.claude/agents/` | The hunter and the reviewer |
| `baz/` | The tools |
| `sandbox/` | Both Docker images |
| `tests/` | `uv run python -m pytest` |
| `lab.py` | A practice app with planted bugs: `uv run python lab.py`, then `/hunt http://localhost:8899` |

## If something is wrong

| You see | Do this |
|---|---|
| The sandbox does not start | Start Docker Desktop. `docker images` must list `baz-sandbox:dev` |
| The image build cannot get Caido | Run `bash sandbox/base/scripts/fetch-caido.sh` on your computer, then build again |
| The agent list is empty after a pause | Normal: they are saved. Type `continue`, or run `.\claude resume` |
| `No hunt with a saved chat was found` | That hunt has no saved chat. Type `/hunt <its name>` in a new one; new agents go on from its files |
| Usage runs out quickly | Say "use 2 hunters at most", or set `model: sonnet` for the hunters |

## Credits and licence

Apache 2.0, see [LICENSE](LICENSE). Baz began as a fork of [Strix](https://github.com/usestrix/strix); the sandbox image and many skills grew from it. Some tools began as code from Hermes (MIT, see [LICENSE-HERMES](LICENSE-HERMES)). The proxy is [Caido](https://caido.io), downloaded during the build under its own terms. Claude Code is Anthropic's; this project is not affiliated with Anthropic.
