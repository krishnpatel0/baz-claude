# fix_verification: withholding and disqualifiers

Reference material for the `fix_verification` skill, moved out of SKILL.md unchanged.

## What Disqualifies a Fix

- It closes your specific payload but not the input class.
- It sanitizes at the wrong layer — after the value was already used, or
  in a helper that other callers bypass.
- It relies on a caller passing the right flag, or on a config the
  operator has to set.
- It fails open: the new check sits inside a `try`/`except` that swallows
  the failure, or returns "allowed" on error.
- It weakens authentication, authorization, tenant isolation, input
  validation, sandboxing, or logging to make something else pass. Never
  do this.
- It silently accepts, truncates, or reinterprets unsafe state instead of
  rejecting it.
- It drags in unrelated refactors, sibling findings, or architectural
  redesign.
- The check reads a value the caller controls or one that is not what it
  seems at the moment the check runs: an identifier from the request
  where the stored record's own value is the one that matters, an
  identity that is regenerated on every request, a body field that an
  earlier middleware has not parsed yet, a header a direct caller can
  set, text that compares differently in another case or encoding, a
  cache that remembers the answer for a different argument.
- The refusal itself leaks. A different status or body for "exists but
  is not yours" and "does not exist" lets the caller enumerate records.
  Deny the way the neighbouring handlers deny, with their status code
  and error body.
- It drops a metric, log line or audit event the changed code emitted.
  The owner uses those to see the attack and the clients that still need
  to migrate.

## Withholding the Fix

If you cannot pass the gates, that is a legitimate outcome — say so
rather than shipping a guess. Attach no `fix_after`: the report keeps the
informational locations it was filed with, and the remediation goes in
prose in `remediation_steps`. State there exactly which gate you could
not clear and what was missing: the command that failed, the service you
could not start, the decision that needs a human.

Withhold and explain when:

- The complete fix depends on an unresolved product or public-API
  compatibility decision.
- The invariant cannot be enforced without cross-subsystem changes you
  cannot validate.
- A legitimate caller would have to change and no part of the fix
  refuses only the attacker (see "What the Fix Asks of Others").
- The fix is only safe if a statement about a system outside the
  repository is true and you have no source for it.
- You could not establish that the vulnerable path is real in the
  current checkout. Do not patch an adjacent weakness as a consolation
  prize, and do not add speculative defense-in-depth to a path you never
  proved was reachable.

A withheld fix still owes the owner an explanation. Say in
`remediation_steps` what you would change, why you did not attach it,
and what the owner has to decide or confirm before anyone writes it.

## What the Operator Must Do

A fix PR is merged by someone who was not in the room. Start `fix_pr_body`
with a short "Before you merge" list whenever any of these apply, and omit
the list when none do:

- **New configuration.** Every environment variable, secret or setting the
  patch reads that did not exist before: its name, what value it needs,
  and exactly what happens when it is not set (requests rejected, feature
  silently off, alerts stop).
- **Credential rotation.** For a secret found in source, the first item is
  "rotate this credential". Removing it from the newest commit does not
  revoke it; it stays valid in the git history until it is rotated. Name
  each credential and where it is issued.
- **Decisions you had to make.** When the right behavior is a product
  choice the code does not settle (may the record's owner still call this route,
  which permission is required, what the limit is, which status code a
  refusal uses), first look for the repository's own precedent: the
  limit, permission name or status the neighbouring handlers use. Follow
  it and cite it. If it does not establish policy for this operation,
  withhold and ask the owner rather than guessing.
- **Answers that change.** Any caller that receives a different status
  or body after the patch, and what it now receives. This list is for
  refusals and error shapes only. A legitimate caller that has to send
  something new is not a line in a PR; that part of the fix is not
  filed.
- **What stays open.** When the patch closes only part of the finding,
  say which part and where the plan for the rest is.

The PR text must describe the diff as it is. Do not write "removes",
"adds a test" or "rate limits" unless a hunk does it.
