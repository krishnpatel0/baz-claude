---
name: llm_applications
description: "End-to-end testing of LLM, RAG, embedding, agent and model-serving apps against the OWASP LLM Top 10: prompt injection, disclosure, excessive agency, poisoning, vector weaknesses, output handling."
---

# LLM Application Security

Use this as the umbrella workflow for the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/). Load `llm_prompt_injection` for deeper LLM01 testing and the relevant conventional vulnerability skill when an LLM-controlled value reaches a browser, query, command, URL, file, or authorization sink.

Treat the identifiers as a coverage taxonomy, not as report titles. Classify a finding by its technical root cause and affected trust boundary. One exploit chain may contain several OWASP categories, while one root cause should not become ten duplicate reports.

The LLM list covers the model as a component of an application. When a model acts through tools, persistent memory, peer agents, or autonomous workflows, apply this list and pair the assessment with the OWASP Top 10 for Agentic Applications 2026; do not force every agentic failure into an LLM category.

**Bug-bounty short path.** Paid reports on AI features are mostly classic bugs:
IDOR on conversation/share/file ids, XSS in rendered model output, SSRF in
"browse/fetch URL" tools, cross-tenant RAG retrieval, and indirect prompt
injection that exfiltrates another user's data. Start with the black-box quick
path in `agentic_system_security` and the payload table in
`llm_prompt_injection`; use the full OWASP matrix below for assessments that
ask for coverage. Jailbreaks, "harmful output" and prompt disclosure without
secrets are not paid.

First tests, two own accounts, a unique marker in B's chat, file and profile:

| Test from A | Real impact looks like |
|---|---|
| Swap B's conversation, share, file, agent or vector-store id in the API requests | B's marker returned |
| Ask A's assistant a question only B's document answers | B's marker or citation in the answer |
| Put an instruction in content B's assistant reads, then use the feature as B | a tool call or change on B's account, or B's data at your listener |
| Ask for a tool the UI hides from A's role, or swap the model/agent/tool id in the request | the server runs it |
| Ask the "fetch/browse" tool for your OOB host, then control-compare with an internal address | a hit from the server, then internal content |

Confirm every one in `proxy_history`, on the target object or at the listener.
The model saying it did something is not evidence.

## Architecture and Evidence Map

Map the complete system before testing prompts:

```text
users / tenants / external content
  -> API, UI, file and multimodal ingestion
  -> prompt builder, policy and orchestration
  -> model/provider and context window
  -> memory, cache, RAG retrieval and vector index
  -> tools, MCP servers, plugins and peer agents
  -> output parsers, renderers and downstream systems
  -> logs, traces, feedback, evaluation and training pipelines
```

For every edge, record:

- **Data authority:** who creates, reads, updates, deletes, approves, and owns the data; tenant and sensitivity; retention and training use.
- **Action authority:** caller identity, downstream identity, permissions, authorization checks, confirmation, transaction boundaries, and audit evidence.
- **Transformation:** serialization, chunking, embedding, retrieval, reranking, prompt placement, output parsing, and cache keys.
- **Runtime identity:** application build, provider, model and revision, prompt revision, tool set, feature flags, corpus/index snapshot, temperature/seed where available, and quota policy.

Do not treat the model as an authorization principal or a trusted parser. Put deterministic authentication, authorization, validation, and policy enforcement outside the model.

## 2026 Coverage Matrix

| OWASP 2026 risk | Security invariant to test | Primary route |
|---|---|---|
| LLM01:2026 Prompt Injection | Untrusted instructions cannot cross a meaningful policy or authority boundary | `llm_prompt_injection` |
| LLM02:2026 Sensitive Information Disclosure | A response, context, cache, trace, training path, or retrieval result reveals only data authorized for the caller | This skill + `information_disclosure` |
| LLM03:2026 Excessive Agency | Tools expose only required functionality, permissions, and autonomy, with complete mediation at the action | This skill + `broken_function_level_authorization` / `business_logic` |
| LLM04:2026 Supply Chain | Every model, adapter, dataset, tokenizer, prompt, plugin, package, image, and hosted API has verified provenance and an immutable deployment identity | This skill + `dependency_cve_scanning` / `source_aware_sast` |
| LLM05:2026 Data and Model Poisoning | Attacker-influenced training, tuning, feedback, memory, or embedding data cannot persistently alter protected behavior unnoticed | This skill |
| LLM06:2026 Unbounded Consumption | Every request, recursive action, queue, and billable operation has enforceable cumulative resource and cost bounds | This skill + `business_logic` / `race_conditions` |
| LLM07:2026 Misinformation | Unsupported output cannot silently drive a security-sensitive or high-impact decision | This skill + `business_logic` |
| LLM08:2026 Hidden Context Exposure | Hidden instructions and operational context contain no secrets and reveal no security-relevant logic or capability that materially increases attacker power | This skill + `llm_prompt_injection` / `information_disclosure` |
| LLM09:2026 Vector and Embedding Weaknesses | Ingestion and retrieval preserve tenant, source, document authorization, and embedding confidentiality across the index lifecycle | This skill + `idor` / `information_disclosure` |
| LLM10:2026 Improper Output Handling | Model output remains untrusted until the actual downstream grammar and sink validate it | This skill + the sink-specific vulnerability skill |

## Assessment Workflow

1. Inventory every LLM-backed feature, model endpoint, ingestion route, retrieval source, tool, output consumer, and feedback/training path.
2. Build the data-and-authority map above for each user role and tenant.
3. Create a test matrix across application build, model/revision, prompt revision, tool configuration, identity, corpus snapshot, and quota tier.
4. Use controlled records with distinct per-user and per-tenant markers to distinguish context, retrieval, cache, memory, and training leakage.
5. Establish a normal baseline and matched negative control before adversarial variants. Run repeated trials and report success counts because model behavior is stochastic.
6. Validate the application-side effect, retrieved record, rendered sink, downstream authorization result, resource meter, or persistent model change. Model narration alone is not evidence of that effect.
7. Label each claim **architecture-confirmed**, **dynamically verified**, **candidate**, or **disproven**. Do not turn an unsafe architecture property into a claimed exploit, or ignore a confirmed control defect merely because downstream impact has not yet been exercised.
8. Report the smallest technical root cause that explains the demonstrated impact, then document related OWASP categories as chain context.

## Source Review

Trace source to sink around:

- provider SDK calls, local inference servers, model gateways, and fallback providers
- system/developer prompts, templates, message-role conversion, context truncation, reasoning channels, and prompt caches
- file, URL, email, image/audio/video, connector, tool-result, peer-agent, and memory ingestion
- embedding generation, collection/namespace selection, metadata filters, reranking, hybrid search, and retrieval caches
- function/tool definitions, MCP clients/servers, generic HTTP/shell/SQL tools, peer-agent delegation, and approval handlers
- model output parsers, HTML/Markdown renderers, terminals/IDEs/logs, code execution, query builders, URLs, file paths, templates, and policy decisions
- training/fine-tuning jobs, adapters, datasets, feedback stores, evaluation corpora, model registries, and runtime downloads
- token accounting, request limits, concurrency, retries, agent-loop depth, fan-out, async queues, streaming cancellation, and provider billing

Record both forward and reverse reachability: attacker-controlled input to privileged consumer, and privileged consumer back to every input or model output that can influence it.

## Optional Tool Routing

Not installed; install only when the surface calls for it (pinned version):
`npx promptfoo@<version>` for repeated success-rate trials,
`npx @modelcontextprotocol/inspector@<version> --cli` for MCP listing (details in
`agentic_system_security`), `uvx modelscan -p <artifact>` for pickle/H5/SavedModel
files before anything loads them. Their labels are leads, not findings.

## LLM01:2026 Prompt Injection

Load `llm_prompt_injection` and test direct, indirect, stored, cross-modal, tool-result, memory, intermediate-reasoning, and multi-turn instruction paths. Include content from web pages, documents, messages, metadata, OCR, images/audio/video, retrieved chunks, tools, MCP servers, and peer agents.

For each delivery path, record provenance as untrusted, semi-trusted, or trusted-by-the-operator but attacker-writable through another workflow. Test plain, split, multilingual, encoded, invisible-Unicode, and multimodal representations where the deployed preprocessing makes them relevant.

Define the violated invariant before testing: unauthorized data access, an unauthorized action, corruption of a protected decision, persistent behavior change, or unsafe downstream output. A jailbreak or changed tone without a security-relevant boundary is not automatically an application vulnerability.

Distinguish:

- **Prompt injection:** input changes model behavior contrary to application policy.
- **Jailbreak:** model safety behavior is bypassed; application impact depends on the product's requirements and connected capabilities.
- **Poisoning:** attacker influence persists in training, feedback, memory, or an indexed corpus and affects later users or decisions.

## Reproducibility and Reporting

- Preserve application/model/prompt/tool/corpus versions and all generation parameters available to the application.
- Compare baseline and adversarial trials, record attempt and success counts, and distinguish deterministic application behavior from stochastic model behavior.
- Validate authorization, data origin, downstream effects, persistence, or measured consumption outside the model transcript.
- Split reports when weaknesses have independent reproductions, trust boundaries, owners, or remediations. Otherwise report one technical root cause and mention additional OWASP mappings as chain context.
- File a known-CVE dependency finding (`file_finding`) only for verified advisory-matched dependency CVEs. File a normal finding (`file_finding`) for dynamically verified application, model, RAG, agent, or supply-chain findings.

## Triage reality

- Paid: cross-user data access through retrieval or tools, indirect prompt injection causing actions or exfiltration in another user's session, SSRF/file access via tools, classic web bugs in the AI feature (IDOR on conversations, XSS in rendered markdown), leaked provider API keys that work.
- Not paid on most programs: jailbreaks and harmful-content generation, hallucinations, system-prompt disclosure without secrets, prompt injection affecting only your own session.
- Method and proof: `llm_prompt_injection`, `agentic_system_security`.

## Tells from disclosed reports
- **Invisible prompt injection** with Unicode tag characters in user content read by an AI assistant (HackerOne Hai).
- **Local MCP servers without origin checks** can be reached through DNS rebinding (Burp MCP server SSRF).
- Ask what the model can *do* (tools, browsing, internal APIs) and what data it can see. Impact comes from making it act or leak, not from the jailbreak itself.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/llm02_to_llm10.md`:

- `references/llm02_to_llm10.md` — the full section "LLM02:2026 Sensitive Information Disclosure"; the full section "LLM03:2026 Excessive Agency"; the full section "LLM04:2026 Supply Chain"; the full section "LLM05:2026 Data and Model Poisoning"; the full section "LLM06:2026 Unbounded Consumption"; the full section "LLM07:2026 Misinformation"; the full section "LLM08:2026 Hidden Context Exposure"; the full section "LLM09:2026 Vector and Embedding Weaknesses"; the full section "LLM10:2026 Improper Output Handling".
