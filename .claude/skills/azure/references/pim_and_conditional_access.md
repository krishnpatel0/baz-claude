# azure: pim and conditional access

Reference material for the `azure` skill, moved out of SKILL.md unchanged.

## Privileged Identity Management (PIM)

[Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) provides time-based and approval-based activation for privileged access. It can govern Microsoft Entra roles, Azure resource roles, and PIM for Groups.

PIM terminology:

- **eligible:** the principal must activate before using the role
- **active:** the principal can use the role without activation
- **permanent/time-bound:** duration of eligibility or assignment
- **activated:** a currently active, time-limited instance created from eligibility

### What to Test

- Permanent active assignments where eligible/JIT access is expected.
- Permanent eligibility without access reviews, expiration, or a business need.
- Roles that activate without MFA, approval, justification, notification, or a short duration.
- Approvers who can approve themselves indirectly, lack separation of duties, or no longer own the system.
- Group-based eligibility where group ownership/membership can be changed by a lower-privileged principal.
- PIM for Groups on role-bearing groups where a lower-privileged principal can alter ownership, membership, or activation controls.
- PIM settings applied to one privileged role but omitted from a custom/equivalent role.
- Directory-role PIM configured while equivalent Azure resource roles remain permanently active, or vice versa.
- Standing service-principal/workload access. Eligible Azure RBAC via PIM is a user-centric control; service principals and managed identities remain standing or time-bounded active assignments, not user-style eligible activations.
- Activation sessions that remain useful through cached tokens, active sessions, delegated jobs, or downstream credentials after the intended window.
- Audit/alert coverage for assignment, activation, approval, renewal, extension, and role-setting changes.

With sufficient Microsoft Graph read permissions, compare current schedule instances:

```bash
az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal,roleDefinition'

az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition'
```

Those endpoints cover Microsoft Entra role schedules. Follow `@odata.nextLink`, and record the exact Graph permissions or delegated role used because weak tokens silently under-enumerate. Azure resource-role PIM is exposed through ARM's `Microsoft.Authorization` role eligibility/assignment schedule resources; keep the two inventories separate:

```bash
az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&\$filter=atScope()"

az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&\$filter=atScope()"
```

Follow `nextLink` there as well. For Entra directory-role inventory, reviewed readers commonly need `RoleEligibilitySchedule.Read.Directory` and `RoleAssignmentSchedule.Read.Directory` or an equivalent delegated role/application permission set.

## Conditional Access and Authentication

[Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview) is Entra's identity-driven policy engine and is evaluated after first-factor authentication.

Review:

- policies in on/off/report-only state and coverage of users, groups, roles, applications, authentication contexts, and workload identities
- exclusions for break-glass accounts, admins, service accounts, guest users, locations, devices, or applications
- admin and management surfaces not covered by phishing-resistant MFA or appropriate authentication strength
- legacy authentication and non-interactive flows that do not receive the intended policy
- device compliance/join trust, named locations, sign-in/user risk, session lifetime, continuous access evaluation, and token protection where used
- policy gaps caused by nested groups, guest/home tenant behavior, service principals, managed identities, or application-specific grant paths
- whether emergency access exclusions are narrowly scoped, monitored, credential-protected, and exercised

For workload identities, Conditional Access applies only in limited cases: directly targeted tenant-owned single-tenant service principals can be controlled, but managed identities, Microsoft-owned service principals, most third-party SaaS service principals, and multitenant app registrations do not inherit human MFA semantics. Target the enterprise application service-principal object, not just the app registration, and verify the control at token issuance.

Use sign-in logs and the Conditional Access result to distinguish policy non-application from policy failure. Report-only evaluation is evidence of intended future control, not enforcement.

## Credential-Equivalent Actions

Treat the following as credential-equivalent or near-equivalent authority when the downstream scope matches:

| Surface | Action or state | Why it matters |
|---|---|---|
| Azure RBAC | `Microsoft.Authorization/roleAssignments/write` | grants new authority directly |
| Root scope | `Microsoft.Authorization/elevateAccess/action` | bridges Entra Global Administrator into Azure root access |
| Managed identity | host config write plus `.../userAssignedIdentities/assign/action` | attaches a stronger identity to attacker-controlled code |
| App object | add secret/cert/federated credential or owner | permits application impersonation |
| Service principal | add credential/owner or modify federation | permits enterprise-app impersonation |
| Storage | `listKeys` or account-key disclosure | enables service/account SAS and broad account access |
| Storage | `generateUserDelegationKey` with matching data rights | enables user delegation SAS issuance |
| Key Vault | secret-value read, key sign/decrypt/wrap, or self-grant path | grants equivalent access even without export |
