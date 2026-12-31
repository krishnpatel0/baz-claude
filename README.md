# Baz for Claude Code

**Baz** (बाज़, *falcon*) turns [Claude Code](https://code.claude.com) into a bug bounty hunting team. A lead agent plans the hunt, sends out hunters side by side, has every finding checked by an independent reviewer, and leaves you reports with screenshots and a script.

![License](https://img.shields.io/badge/license-Apache%202.0-3b82f6?style=flat-square) ![Python](https://img.shields.io/badge/python-3.12+-f97316?style=flat-square) ![Sandbox](https://img.shields.io/badge/sandbox-Kali%20%2B%20Docker-0f172a?style=flat-square) ![Skills](https://img.shields.io/badge/skills-187-f59e0b?style=flat-square)

- **Your Claude plan, or another provider.** Log in with Claude and you need no key, or use a key with any models you like, one per role (see [API mode](#api-mode-other-providers-and-models)).
- **187 skills** that agents load when they need them, from IDOR and OAuth to smart contracts.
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
2. **Recon.** Subdomains and dangling DNS (takeovers), live hosts, JavaScript, archived pages, dorks, hidden endpoints. It ends with a check of what nobody looked at.
3. **Hunt.** Hunters each take a feature, a host or an idea. They use the product and read its docs first, work out what its developers took for granted, and test that, rather than run down a checklist. Skills add depth when an idea needs it, and what one learns the others see on a shared board.
4. **Prove.** A bug is reproduced, photographed step by step and pushed to its real impact.
5. **Review.** A reviewer with a fresh eye repeats it from the report alone and suggests a severity.

You can write to the lead at any time, for example "send two hunters at the export feature".

## Install

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/), [uv](https://docs.astral.sh/uv/), Git, a Claude plan (or another provider's key) and about 30 GB of free disk. It is developed on Windows 11; macOS and Linux are untested.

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

The first time, sign in and say yes to trusting the folder and its `baz` tools. On macOS or Linux, run `claude` in the folder instead. In the Claude desktop app, open the folder in the Code tab. To use another provider instead of a Claude login, start with [API mode](#api-mode-other-providers-and-models).

## API mode: other providers and models

`.\claude api` runs the same hunts on another provider's key. Type your choice in the terminal first, then start it in the same window (Windows only):

```powershell
$env:BAZ_LLM = "openai/maker/model"
$env:LLM_API_KEY = "your key"
$env:LLM_API_BASE = "https://openrouter.ai/api/v1"
$env:LLM_RPM = "60"                    # optional
$env:LLM_DAILY_TOKENS = "1000000000"   # optional
.\claude api
```

| Variable | What it sets |
|---|---|
| `BAZ_LLM` | The model for every role |
| `BAZ_LLM_LEAD` | The lead, and any hunter the lead starts with `model: opus` |
| `BAZ_LLM_HUNTER` | The hunters |
| `BAZ_LLM_REVIEWER` | The reviewers |
| `BAZ_LLM_HELPER` | The small helper that reads web pages |
| `LLM_API_BASE`, `LLM_API_KEY` | The provider. Always type both, so a key never goes to the wrong one |
| `LLM_RPM` | Optional: your provider's requests-per-minute limit, for everything together. Left out, there is no limit, unless you saved `GATEWAY_RPM` |
| `LLM_DAILY_TOKENS` | Optional: pause the hunt at this many tokens in any 24 hours. Left out, there is no limit, unless you saved `GATEWAY_DAILY_TOKENS` |

- **One model per role.** A role's own variable wins over `BAZ_LLM`, so you can set `BAZ_LLM` and change only the hunters.
- **Check the first line it prints.** It shows the models, the provider and the limit that will be used.
- **It lasts until you close the window.** Values saved permanently in Windows are ignored, because Strix and the older Baz use the same names.
- **Model names** are the provider's own. `openai/` or `openrouter/` in front, as Strix writes them, is removed: `openai/maker/model` becomes `maker/model`, while `openai/gpt-6-luna` stays as it is.

**What the provider needs.** Claude's own format (`/v1/messages`), not only OpenAI's, and a model with tool use and a context of about 256,000 tokens. Some models refuse security work; check that before a long hunt.

**An optional request limit.** Set `LLM_RPM` to what your provider allows. Before each request the agent then waits for a free slot. There is one count for all roles, models, providers and open API-mode hunts together. It stops at three quarters of `LLM_RPM` (45 of 60), because it can't see retries and a few background requests. At most five agents run at once.

**An optional daily token limit.** Some providers cap the tokens you may use in a day. Set `LLM_DAILY_TOKENS` a little below that cap and the whole hunt pauses there instead of failing halfway. It tells you when to go on, and `.\claude api resume` wakes the same agents. It counts what API mode used in the last 24 hours in this folder, cached input included; failed requests and use of the key elsewhere aren't in it.

**Save a default**, so that `.\claude api` works without typing anything:

1. Copy `.claude\api.example.json` to `.claude\api.json`, which stays out of git.
2. In it, set `ANTHROPIC_BASE_URL` (without `/v1`) and the models: `model` is the lead; under `modelOverrides`, `claude-opus-5` is the hunters and `claude-opus-5-6` the reviewers. `ANTHROPIC_DEFAULT_HAIKU_MODEL` is the helper.
3. In `~/.baz/cli-config.json`, under `env`, put `GATEWAY_API_KEY`, and `GATEWAY_RPM` and `GATEWAY_DAILY_TOKENS` if you want those limits.

Claude Code may show hunters as "Opus 5" and reviewers as "Opus 5.6" in this mode; the first line it printed is what really runs. It asks for the deepest thinking (`CLAUDE_CODE_EFFORT_LEVEL` in the same file), though not every provider applies it.

> [!WARNING]
> The provider sees everything the agents send: targets, test logins and any data they find. Don't use one you don't trust, and check that a private program allows it. Some providers also forbid proxies or routers in front of their key; Baz uses none.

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
| `.\claude api` | A new chat on another provider ([API mode](#api-mode-other-providers-and-models)) |
| `.\claude api resume` | Reopen a hunt in API mode; add a hunt name if you like |
| `dir hunts` | The names of your hunts |

Agents can only be woken in their own chat, so use `resume` rather than `/hunt` to go on with a hunt. On macOS or Linux: `claude --resume $(uv run python -m baz.hunt)`.

**Permissions.** With a Claude login, auto mode suits hunts: press Shift+Tab until the line under the prompt says auto mode. It may stop an agent from deleting test data; you can add an exception for your own test accounts in `/permissions`, Auto mode tab. API mode never stops to ask (it starts in `dontAsk` mode, shown as "don't ask on" under the prompt): Baz's tools, web search and files in `hunts/` are allowed, and anything else is refused at once, so the agent goes on another way. To allow more, add a rule to `.claude/settings.local.json`.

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
| `GATEWAY_API_KEY`, `GATEWAY_RPM`, `GATEWAY_DAILY_TOKENS` | The saved key, request limit and daily token limit for API mode |

**Models with a Claude login.** Hunters and the reviewer run on the model named in `.claude/agents/hunter.md` and `reviewer.md` (`model:`). The reviewer has the stronger one, with high effort, because it decides what goes out. The lead runs on your own default model (`/model`), with high effort (`effortLevel` in `.claude/settings.json`). `sonnet` makes your plan last longer. API mode sets its own models and leaves these alone.

**Report library.** `search_reports` and `search_payloads` read a library of disclosed reports in `~/.baz/knowledge`. It is not part of this repo: build it with `uv run baz knowledge build` in [Baz](https://github.com/krishnpatel0/baz). Hunts work without it.

Two things are set for this folder only:

- **Long chats are summarised** at about 215,000 tokens for the lead (`CLAUDE_CODE_AUTO_COMPACT_WINDOW` in `claude.cmd`) and 200,000 for a hunter (`autoCompactWindow` in `.claude/agents/hunter.md`). It happens about 33,000 below the number you set. Lower uses fewer tokens, higher remembers more detail.
- **Skills that have nothing to do with hunting are hidden** from Claude (`skillOverrides` in `.claude/settings.json`), because the list has a size limit and ours were being cut. You can still type them. Put your own personal ones in `.claude/settings.local.json`.

## The sandbox

| Image | Built from | Holds |
|---|---|---|
| `baz-sandbox:dev` | `sandbox/base` | Kali with the testing tools: subfinder, httpx, katana, nuclei, naabu, nmap, ffuf, sqlmap, Arjun, jwt_tool, interactsh, trufflehog, gitleaks, opengrep, trivy, Foundry, wordlists, Caido |
| `baz-claude:dev` | `sandbox` | The image above plus the hunt's browser windows and `fuzz-inputs`, which puts strange values into every field of a captured request and groups the answers |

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

## Skills (187)

Each one is a folder in `.claude/skills/` with a `SKILL.md`: what to look for, how to test it, payloads, and what does not count as a bug. Agents load the ones that fit. To add your own, add a folder.

<details>
<summary><b>All skills by topic</b></summary>

| Topic | Skills |
|---|---|
| **Hunting method** (11) | `hunt`, `creative_hunting`, `zero_day_hunting`, `advanced_techniques`, `exploit_chaining`, `disclosed_patterns`, `counterevidence`, `semantic_confusion`, `blind_oob_exploitation`, `post_exploitation`, `hypothesis` |
| **Accounts and reports** (7) | `account_setup`, `filing_and_evidence`, `finding_review`, `severity_calibration`, `poc_engineering`, `fix_verification`, `secret_validation` |
| **Recon and dorks** (16) | `asset_discovery`, `asset_acquisition`, `osint_org`, `shodan`, `search_dorks`, `dork_library`, `hidden_surface`, `input_fuzzing`, `forbidden_and_hidden`, `javascript_analysis`, `parameter_discovery`, `vhost_and_visual_recon`, `origin_and_waf`, `version_hunting`, `version_1day`, `infrastructure_lifecycle` |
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
| `baz/` | The tools; `baz/api.py` is API mode and its limits |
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
| API mode says `Type both LLM_API_BASE and LLM_API_KEY` | One of them is missing in this window. Set both, or neither to use your saved provider |
| API mode: `model not found` or a 404 | Use the provider's exact model name, and an address that offers `/v1/messages` |
| API mode: error 429 | You passed the provider's limit. Stop the hunt and set `LLM_RPM`, or a lower one |
| API mode: agents wait a lot | They are queuing for the request limit. Say "use 3 hunters at most" |

## Credits and licence

Apache 2.0, see [LICENSE](LICENSE). Baz began as a fork of [Strix](https://github.com/usestrix/strix); the sandbox image and many skills grew from it. Some tools began as code from Hermes (MIT, see [LICENSE-HERMES](LICENSE-HERMES)). The proxy is [Caido](https://caido.io), downloaded during the build under its own terms. Claude Code is Anthropic's; this project is not affiliated with Anthropic.
