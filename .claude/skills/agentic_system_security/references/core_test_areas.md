# agentic_system_security: core test areas

Reference material for the `agentic_system_security` skill, moved out of SKILL.md unchanged.

## Core Test Areas (continued)
### Executable Component Supply Chain

Every skill, plugin, MCP server, model adapter, package, and update channel is an executable or behavior-shaping dependency. Record:

- canonical source, publisher, package namespace, pinned version and integrity/provenance
- install/update mechanism, manifest/lockfile/config source, mutable tags, automatic updates, and rollback path
- declared and effective permissions, credentials, filesystem/network access
- transitive dependencies and lifecycle scripts
- review/approval ownership and last verification date

In agent and MCP configs, inspect `command: npx` with `-y` and a bare package or
binary name. The process can fetch code without an interactive prompt and then
run it with the agent's authority. Load `npx_confusion` to determine whether the
name resolves locally, becomes a public package spec, and belongs to the
intended publisher.

Test missing/private-name fallback, typosquatting exposure, mutable remote instructions, compromised-update blast radius, and whether an “instruction-only” component can invoke tools or modify executable files. Resolve `latest`, floating git refs, and mutable image tags to immutable versions or digests before launch. Do not claim or publish contestable package names as proof, and do not execute unknown packages just to discover what they are.

Load `infrastructure_lifecycle` when a skill, plugin, MCP server, model adapter, tool-schema origin, package namespace, or update endpoint is retired, mutable, or externally reassignable. Passive receipt of an agent heartbeat or catalog request does not authorize returning tool definitions, prompts, commands, or executable content.

### Output, Telemetry, and Failure Modes

- Validate model/tool output before it reaches HTML, shell, SQL, URLs, file paths, templates, or a second agent.
- Ensure logs record initiating user, tool/server identity, sanitized arguments, approval, target, result, and correlation ID without storing secrets.
- Test timeout, tool error, truncated output, malformed result, model retry, and policy-service failure. Failures should not silently switch to a more privileged tool or credential.
- Verify kill switches, credential revocation, and disabling a component actually terminate active sessions and queued work.
