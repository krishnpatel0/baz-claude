---
name: graphql
description: "Advanced GraphQL features: federation _entities, Relay ids and cursors, subscriptions, persisted queries, defer, OneOf, uploads, WAF query reshaping. Load graphql_security first for the basic workflow and proof."
---

# GraphQL: advanced features

Load `graphql_security` first: it has endpoint and schema recovery, the
authorization and injection probes, batching, proof and disclosed reports. Come
here when the target uses one of the features below.

## Resolvers and Relay

**Edge/Child Resolver Gaps**

Parent resolver checks auth, child resolver assumes it's already validated:
```graphql
query {
  user(id:"FOREIGN") {
    id
    privateData { secrets }  # Child may skip auth check
  }
}
```

**Relay Node Resolution**

Decode base64 global IDs, swap type/id pairs:
```graphql
query {
  node(id:"VXNlcjoxMjM=") { ... on User { email } }
}
```
Ensure per-type authorization is enforced inside resolvers. Verify connection filters (owner/tenant) apply before pagination; cursor tampering should not cross ownership boundaries.

## OneOf Inputs

Discover `@oneOf` input types through the schema or `__Type.isOneOf`. They require exactly one non-null field, with every other field omitted. Test both inline literals and variables with zero fields, two selectors, and an extra null-valued selector; all must fail coercion. Then test authorization independently for each valid selector (ID, username, organization/email), since schema exclusivity does not ensure identical tenant checks in each resolver branch. Confirm the deployed implementation supports OneOf before treating acceptance as a specification violation ([GraphQL September 2025](https://spec.graphql.org/September2025/#sec-OneOf-Input-Objects)).

## Cursor Manipulation

Decode cursors (usually base64) to:
- Manipulate offsets/IDs
- Skip filters
- Cross ownership boundaries

## Directives

**@defer/@stream**
```graphql
query {
  me { id }
  ... @defer { adminPanel { secrets } }
}
```
May return gated data in incremental delivery. Confirm server supports incremental delivery.

**Custom Directives**

@auth, @private and similar directives often annotate intent but do not enforce—verify actual checks in each resolver path.

## Federation Exploitation

**SDL Exposure**
```graphql
query { _service { sdl } }
```

**Entity Materialization**
```graphql
query {
  _entities(representations:[
    {__typename:"User", id:"TARGET_ID"}
  ]) { ... on User { email roles } }
}
```
Gateway may enforce auth; subgraph resolvers may not. Look for cross-subgraph IDOR via inconsistent ownership checks.

## Subscription Security

- Authorization at handshake only, not per-message
- Subscribe to other users' channels via filter args
- Cross-tenant event leakage
- Abuse filter args in subscription resolvers to reference foreign IDs

## Persisted Query Abuse

- APQ hashes leaked from client bundles
- Replay privileged operations with attacker variables
- APQ is a cache, not an allowlist: sending `query` with its sha256 registers any operation; only a real allowlist (trusted documents) refuses it
- Validate hash→operation mapping enforces principal and operation allowlists

## File Uploads

GraphQL multipart spec:
- Multiple Upload scalars
- Filename/path traversal tricks
- Unexpected content-types, oversize chunks
- Server-side ownership/scoping for returned URLs

## WAF Evasion

**Query Reshaping**
- Comments and block strings (`"""..."""`)
- Unicode escapes
- Alias/fragment indirection
- JSON variables vs inline args
- GET vs POST vs `application/graphql`

**Fragment Splitting**

Split fields across fragments and inline spreads to avoid naive signatures:
```graphql
fragment a on User { email }
fragment b on User { password }
query { me { ...a ...b } }
```

## Other bypasses

- Cache: a CDN caching GET queries without keying on `Authorization` serves one user's answer to another.
- A GraphiQL or Playground page that accepts a query from the URL or `postMessage` runs it with the victim's session.

## Proof

Standard and controls are in `graphql_security`. For these features also name the
resolver path that missed enforcement (parent checked, child not; gateway checked,
`_entities` not; HTTP checked, subscription not) with the exact selection set.
