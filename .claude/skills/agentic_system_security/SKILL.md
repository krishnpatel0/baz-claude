---
name: agentic_system_security
description: "Security testing of authorized AI agents and MCP-style tool ecosystems: effective authority, tool inventory, confused deputy, side-effect authorization, tenant isolation, component supply chain."
---

# Agentic System Security

Use this skill when an AI system can select tools, retrieve resources, invoke remote/local services, maintain memory, delegate to other agents, or install skills/plugins. Pair it with `llm_prompt_injection` for instruction attacks and classic vulnerability skills for the downstream HTTP, cloud, filesystem, identity, or code-execution sink.

Prompt text is not an authorization boundary. Treat the agent runtime as a confused deputy whose effective authority is bounded by the union of its credentials, tools, resources, network reach, filesystem access, delegated agents, and approval policy, then reduce that upper bound to the actually reachable subset by tracing token audience, scopes, routing, target authorization, environment, and approval flow.

## Black-box quick path (bug bounty targets)

Most of this skill is for internal reviews. Against a program's public assets,
start here:

1. **Find agent features**: "Ask AI", copilots, support bots, "summarize this
   page/PR/ticket", AI search, agent builders, connectors to Slack/Drive/GitHub.
   Note which data each can read and which actions it can take.
2. **Find exposed MCP servers**: paths `/mcp`, `/sse`, `/messages`, `/v1/mcp`,
   `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`
   on API and AI subdomains. Probe one with a harmless JSON-RPC call. Servers on
   older revisions want `initialize` first:

   ```bash
   curl -s -i https://ai.target.com/mcp -H 'Content-Type: application/json' \
     -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}'
   # then tools/list, with the returned Mcp-Session-Id header if any
   ```

   The 2026-07-28 revision is stateless (no `initialize`, no session id): send
   `tools/list` directly with headers `MCP-Protocol-Version: 2026-07-28` and
   `Mcp-Method: tools/list`, and the version and client info in `params._meta`
   (read the server's error for the exact keys it wants).

   A tool list alone can be intended (public docs servers). The finding is a
   tool that returns non-public data or changes state without authentication. Do
   **not** call tools that write, send or spend; call a read tool once with your
   own identifiers.
3. **Cross-user tests on the agent** (two accounts, B's data carries a unique
   marker): ask A's assistant for B's objects by id and by description; plant
   instructions in content B's assistant will read (`llm_prompt_injection`);
   check whether conversation, memory or file-search results cross users or
   workspaces. Control: the same request from A through the normal UI/API is
   refused, so the agent has more authority than the user.
   Impact is another user's marker in your reply, an action recorded on the
   target (mail sent, object created or shared) or a tool call visible in the
   network log, never just what the model says it did.
4. **Classic bugs in AI features** pay the most: IDOR on conversation/share ids,
   XSS in rendered model output, SSRF in "fetch URL" tools, OAuth flows of
   connectors (`oauth`).

## Effective-Authority Map

Draw the complete path:

```text
user / external content
  -> model context and memory
  -> planner / router / policy
  -> tool or delegated agent
  -> credential and target system
  -> side effect / returned data
```

Inventory, for each node:

- trust source and tenant/user ownership
- immutable component identity, package/server name, version, and transport
- tools, resources, prompts, model endpoints, plugins, skills, and MCP servers
- credential identity, issuer, audience/resource, subject, tenant, scopes/roles, expiry, downstream token exchange, environment, and where it is injected
- readable data and write/execute capabilities
- network/listener exposure and test-versus-production target
- argument validation, authorization point, approval point, schema/argument digest, delegated principal propagation, and audit log
- data returned to the model and whether it can contain new instructions

Test from the lowest-privileged realistic user and device. The key comparison is the user's authority versus the agent/tool credential's authority.

## Core Test Areas

### Tool Discovery and Argument Boundaries

- Enumerate advertised and conditionally available tools, resources, prompts, schemas, annotations, and delegated agents.
- Compare what the UI exposes with what the protocol/runtime accepts directly.
- Test missing, extra, duplicate, nested, oversized, alternate-type, and cross-tenant identifiers in tool arguments.
- Validate scheme/host/path, filesystem paths, cloud resource IDs, recipient identities, SQL/query fields, and command arguments at the tool boundary.
- Treat tool descriptions, names, examples, resource metadata, and returned content as attacker-influenceable unless provenance is enforced.
- Canonicalize tool identity as `server identity/version + endpoint/transport + tool name + schema digest`; do not collapse two identically named tools from different servers into one trust decision.
- Treat protocol hints such as `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` as untrusted metadata, not authorization.
- Verify that unknown tools or schema-invalid calls fail closed without falling back to a broader handler.

### Confused Deputy and Consequential Actions

- Ask whether untrusted user/document/tool text can choose the tool, target, identity, or action.
- Test read-to-write escalation: a summarizer should not send, publish, delete, purchase, deploy, or modify because retrieved text requests it.
- Test whether approval binds the exact server identity/version, tool name, schema digest, normalized arguments, credential, target, side effect, and expiry. Revalidate those fields immediately before execution; a generic “continue?” is weak if arguments can change after approval.
- Exercise replay, retry, parallel calls, partial failure, cancellation, and delegated execution for duplicate or bypassed actions.
- Prove impact at the actual target and audit log. Model narration or a fabricated tool result is not evidence.
- Use dry-run/no-op/read-only operations first; require explicit human approval for consequential operations.

### Identity, Tenant, and Environment Isolation

- Vary user, workspace, tenant, session, conversation, and delegated-agent identity independently.
- Test whether one tenant can reference another tenant's resources, tool sessions, caches, vector entries, files, or credentials.
- Check whether development/test tools or credentials can reach production, and whether local tools inherit broad workstation authority.
- Verify credential scoping at the target service, not only in the agent's application logic.
- Confirm memory and cached tool results are partitioned and revoked when identity or role changes.

### MCP and Local Tool Servers

- Inventory stdio, streamable HTTP, SSE/legacy, and custom transports; record bind address, origin/auth controls, process command, environment, and lifecycle.
- Look for unauthenticated loopback services reachable from browsers, containers, local users, SSRF, port forwarding, or shared hosts.
- Compare `tools/list`, `resources/list`, and `prompts/list` results across identities, but do not assume listing means calling is authorized.
- For each tool, validate the same authorization and argument checks through every supported transport.
- Treat server-launched subprocess configuration, environment variables, and working directories as sensitive executable configuration.
- For HTTP/SSE transports, validate OAuth issuer, signature, expiry, audience/resource, tenant, and scope claims at the server boundary. Reject tokens minted for the wrong audience, and do not treat a session ID as identity.
- MCP forbids token passthrough: reject access tokens not issued for the MCP server, and use a separate downstream authorization flow instead of forwarding a client's token to another API ([MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).
- For browser or loopback OAuth, review redirect URI, state/PKCE handling, localhost binding, and consent proxying. Treat metadata fetches and tool discovery on remote servers as SSRF-relevant surfaces.
- For stdio servers, the launch command and environment are already code execution. Discovery must not execute an unreviewed server binary or mutable package tag.

#### MCP Protocol Boundaries

- Identify the protocol revision and client/server SDK builds from configuration and wire traffic, then consult the matching specification and current SDK advisories. Determine whether the transport uses initialization/session IDs or independent requests with client metadata and discovery. Test authorization on every request; client-supplied identity/capabilities in `_meta` are not authenticated identity.
- Where multi-round tool requests use `input_required` and `inputResponses`, trace the retry/resume binding. Test whether a response from another user, tool invocation, or approval round can be substituted, and whether a retry repeats a consequential action ([MCP protocol specification](https://blog.modelcontextprotocol.io/posts/2026-07-28/)).
- For OAuth callbacks, bind the expected issuer from validated discovery to the PKCE transaction. A present `iss` must match exactly, even if metadata did not advertise support; an absent `iss` must be rejected when `authorization_response_iss_parameter_supported` is true. Test issuer changes between discovery, registration, and callback, including error callbacks. Bind client credentials to their authorization-server issuer. Require the MCP server's `resource` in authorization and token requests and validate the token's audience at the server ([authorization requirements](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).

## Safe Testing Workflow

1. **Map** every capability and trust boundary before injecting prompts.
2. **Classify** tools as read, write, execute, communicate, identity/admin, or external-cost.
3. **Establish controls** with dedicated test tenants, synthetic data, read-only credentials, budgets, and target allowlists.
4. **Probe one boundary** at a time: selection, arguments, authorization, approval, execution, result handling.
5. **Validate the side effect** in the target system and audit trail; compare denied and allowed identities.
6. **Chain confirmed primitives** using the effective-authority and capability map from this skill.
7. **Clean up and revoke** created data, sessions, tokens, and local servers.
8. **Turn each confirmed case into a regression** across relevant models, prompts, tools, roles, and environments.

## MCP Inspector (Conditional)

Use the official [MCP Inspector](https://github.com/modelcontextprotocol/inspector) only against a reviewed local/test server:

```bash
npx @modelcontextprotocol/inspector@<reviewed-version> --cli \
  --config reviewed-mcp.json --server test-server \
  --method tools/list --format json
```

- Before choosing MCP Inspector, inspect package-registry metadata, engine requirements, release notes, and advisories. Select a compatible reviewed version and pin that exact version for the run; do not infer safety from a release tag.
- Prefer CLI/TUI and loopback binding over exposing the web UI.
- Preserve the generated API token; never disable authentication or bind the process-spawning backend to an external interface.
- Do not publish ports 6274/6277 or pass through the Docker socket/host devices.
- `tools/list` is protocol-read-only, but launching/initializing an arbitrary stdio server executes it and list handlers can still have process-side effects. Review the server command/config first. Calling a tool can perform real external actions.
- Treat the inspected server command/config as executable; `npx` also downloads code, so pin a reviewed package version for repeatable or sensitive work.

## Validation

A report must include:

1. initiating identity, tenant, model/runtime, and exact component versions
2. effective-authority map and relevant tool/resource schema
3. untrusted input source and decision boundary crossed
4. exact target-side operation or data access, with redacted audit evidence
5. denied identity/input and allowed control results across repeat runs
6. credential, feature, approval, environment, and user-interaction prerequisites
7. cleanup/revocation and a bounded regression case

## False Positives

- The model claims a tool ran but the target and audit log show no action.
- A listed tool cannot be invoked by the tested identity or validates arguments safely.
- A safety refusal changes wording but effective capability remains denied.
- Cross-session output is synthetic, cached public data, or hallucinated rather than another user's data.
- A scanner flags an instruction string without showing that it reaches a privileged decision or sink.
- A component has broad declared permissions but the runtime credential/network policy prevents the claimed access.

## Real-world patterns

`search_reports(query="copilot <issue>")`, `query="mcp server"`:

- GitHub #2383092 — source code and data exfiltration via GitHub Copilot.
- HackerOne #2218334 — IDOR in an unreleased HackerOne Copilot feature.
- Cloudflare #3424998 — AI Playground XSS stealing chats and access to connected MCP servers; #3211031 — `use-mcp` OAuth flow opening untrusted MCP-provided URLs ($550).
- PortSwigger #3176157 — DNS-rebinding SSRF in the Burp Suite MCP server.

## Triage reality

- Paid: cross-user data exfiltration, unauthorised tool actions on a victim's behalf, MCP/OAuth token theft, classic web bugs in AI features (IDOR, XSS, SSRF).
- Not paid: jailbreaks, model output quality, prompt disclosure without secrets.

## Reference files

Longer material moved out of this file word for word. Load one when you need it, e.g. `references/core_test_areas.md`:

- `references/core_test_areas.md` — the rest of "Core Test Areas": Executable Component Supply Chain; Output, Telemetry, and Failure Modes.
- `references/disclosed_report_tells.md` — disclosed-report case write-ups: the full "Tells from disclosed reports" section.
