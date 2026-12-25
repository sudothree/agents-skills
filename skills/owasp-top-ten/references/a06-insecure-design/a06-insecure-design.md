# A06:2025 Insecure Design

Source: [OWASP Top 10:2025 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A06_2025-Insecure_Design/#list-of-mapped-cwes) on this page.

## Overview

Insecure design covers missing or ineffective control design, including business logic and unwanted state changes. The OWASP page describes it as design and architecture flaws rather than implementation detail, with a call for threat modeling, secure design patterns, reference architectures, and a secure development lifecycle. It separates design flaws from implementation defects because a secure design can still have implementation defects, while an insecure design cannot be fixed by a perfect implementation when the required control was never designed.

The page's prevention guidance:

- Establish a secure development lifecycle with AppSec involvement.
- Use secure design patterns and paved-road components.
- Threat-model authentication, access control, business logic, and key flows.
- Integrate security requirements and language into user stories and misuse cases.
- Add plausibility checks at every tier from frontend to backend.
- Write tests for critical flows and segregate tenants by design.

An attacker can abuse a booking or discount workflow by sending a quantity or sequence the design never expected, or apply a group discount to hundreds of seats in one request.

## What fails

The flaw is in the design, not in an implementation detail. Missing controls, weak trust boundaries, unchecked business rules, or flows that trust the client cannot be fixed by a safer line of code. Examples: a refund that trusts a client-supplied amount, a reset flow with no replay limits, a critical endpoint with no quota, or one tenant able to address another by design. A06 is distinct from A01 and A02: no coding mistake creates the hole, the plan itself allows it.

## When to apply

- Designing a new feature, workflow, state machine, or multi-step process.
- Handling money, inventory, quotas, approvals, or privilege changes.
- Defining trust boundaries between client, gateway, service, and database.
- Designing multi-tenant data access or shared services.
- Reviewing critical flows for misuse cases before code exists.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Business workflow step skipped or out of order | [CWE-841](classifications/cwe-841.md) | - | 2.3.1 | Page cites no ASVS chapter; requirement from ASVS V2.3. |
| Client-side enforcement of a server-side control | [CWE-602](classifications/cwe-602.md) | - | 2.2.2 | Page cites no ASVS chapter; requirement from ASVS V2.2. |
| Missing rate limit or anti-automation control | [CWE-799](classifications/cwe-799.md) | - | 2.4.1 | Page cites no ASVS chapter; requirement from ASVS V2.4. |
| Trust boundary violation | [CWE-501](classifications/cwe-501.md) | - | 2.2.1 | Page cites no ASVS chapter; requirement from ASVS V2.2. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A06_2025-Insecure_Design/#list-of-mapped-cwes) on the OWASP page. The page cites no ASVS chapter; ASVS IDs are taken directly from OWASP ASVS 5.0.0.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Move security review to requirements and design, not only to code.
- Threat-model authentication, access control, business logic, and flows that move money or privileges.
- Derive security decisions from server-side records. Never trust a client-supplied price, role, quantity, or total.
- Give state-changing flows explicit limits: rate limits, quotas, idempotency, and re-verification of the actor for sensitive steps.
- Enforce each business rule in one shared service or domain policy used by every route.
- Segregate tenants by design with a tenant key enforced in every query and service boundary.
- Accept state transitions only through a fixed transition table or allowlist.
- Write misuse cases as tests: negative quantity, replay, out-of-order steps, and concurrent requests.

## Rules

### Business workflow step skipped or out of order

- Accept state transitions only through a fixed transition table or allowlist; reject any status or next state named in request input.
- Check quota and balance inside the same transaction that changes them, and re-read state before commit so concurrent requests cannot both pass.
- Compile use cases and misuse cases per tier and write unit, integration, or end-to-end tests that validate the flow against the threat model.

### Client-side enforcement of a server-side control

- Derive security from server-side records. Never trust a client-supplied price, role, quantity, or total for a decision.
- Add plausibility checks at every tier. Reject values that make no business sense, not only values with the wrong type.

### Missing rate limit or anti-automation control

- Give state-changing flows explicit limits: rate limits, quotas, idempotency, and re-verification of the actor for sensitive steps.
- Apply rate limits and quotas per user or account on costly and enumerable endpoints, not only at the network edge.

### Trust boundary violation

- Segregate tenants by design with a tenant key enforced in every query and service boundary, not by a filter that someone can forget.
- Separate tiers at system and network layers so one compromised service cannot reach all data directly.
- Enforce each business rule in one shared service or domain policy used by every route; do not duplicate it in one handler and leave a second route unguarded.

### Category-wide controls

- Establish a secure development lifecycle with accountable owners.
- Use an approved library of secure design patterns and paved-road components instead of inventing each control.
- Threat-model the critical parts: authentication, access control, business logic, and the flows that move money or privileges.
- Write security requirements and controls into user stories, including failure behavior and limits.

## During coding checklist

- [ ] Which threat model covers this feature, and does the design answer each threat?
- [ ] Can the client influence a decision that should come from server state?
- [ ] Does every state-changing flow have a rate limit, quota, or idempotency control?
- [ ] Is the tenant boundary enforced in the data layer?
- [ ] Are misuse cases written as tests, such as negative quantity, replay, and out-of-order steps?
- [ ] Does a sensitive step re-check the actor or require re-authentication?

## Language notes

### Go

- Use `rate.Limiter` or a shared rate-limit middleware for per-user and per-account limits.
- Use `BeginTx` and `SELECT ... FOR UPDATE` when a quota or balance check must be atomic with the update.
- Check `RowsAffected` and commit only when the expected row changed.

### Python

- Use a per-user limiter in a shared middleware or service layer.
- Use a database transaction with `SELECT ... FOR UPDATE` for quota and balance checks.
- Re-read the row before commit when two requests can change the same state.

### PHP

- Use a per-user limiter in middleware or a service layer.
- Use `DB::transaction` in Laravel or a DBAL transaction with `FOR UPDATE` in Symfony.
- Re-read the row before commit when two requests can change the same state.

### JavaScript

- Node.js and Next.js compute prices, limits, ownership, and workflow transitions on the server from stored state; never accept client-calculated totals or role flags.
- Apply rate limits, quotas, and idempotency keys to state-changing endpoints.
- React UI gating, hidden routes, and client form checks are user experience only and can be bypassed.
- Model each workflow step with an explicit transition table and reject unknown states.

## Go example

[A06 Go example](../../examples/go/a06-insecure-design/a06-insecure-design.md): a refund endpoint that trusts a client amount and has no limit, paired with a design that reads the amount from the order, enforces a quota, and requires an idempotency key.

## Python example

[A06 Python example](../../examples/python/a06-insecure-design/a06-insecure-design.md): a refund endpoint that trusts a client amount and has no limit, paired with a stored order amount, per-user limiter, ownership check, and idempotency key.

## PHP examples

- [A06 Vanilla PHP example](../../examples/php/vanilla/a06-insecure-design/a06-insecure-design.md): a refund endpoint that trusts a client amount and has no limit, paired with a stored order amount, per-user limiter, ownership check, and idempotency key.
- [A06 Laravel example](../../examples/php/laravel/a06-insecure-design/a06-insecure-design.md): a refund endpoint that trusts a client amount and has no limit, paired with a stored order amount, per-user limiter, ownership check, and idempotency key.
- [A06 Symfony example](../../examples/php/symfony/a06-insecure-design/a06-insecure-design.md): a refund endpoint that trusts a client amount and has no limit, paired with a stored order amount, per-user limiter, ownership check, and idempotency key.

## JavaScript examples

- [A06 Node.js example](../../examples/javascript/node/a06-insecure-design/a06-insecure-design.md): a refund endpoint that trusts a client amount and step, paired with stored totals, ownership, limiter, and idempotency.
- [A06 Next.js example](../../examples/javascript/nextjs/a06-insecure-design/a06-insecure-design.md): a server action that trusts client price and workflow state, paired with server-derived values and transition checks.
- [A06 React example](../../examples/javascript/react/a06-insecure-design/a06-insecure-design.md): client-only price and role checks, paired with server-owned totals and a note that UI checks are not authorization.

## Audit checklist

### Business workflow step skipped or out of order

- [ ] Do flows continue on an unexpected state instead of stopping?
- [ ] Do state changes accept only transitions from a fixed table, rejecting any state named by the client?
- [ ] Are quota and balance checks performed inside the transaction that changes them?

### Client-side enforcement of a server-side control

- [ ] Are any business decisions based on client-supplied amounts, roles, or identifiers?

### Missing rate limit or anti-automation control

- [ ] Do state-changing endpoints lack limits, idempotency, or step ordering?
- [ ] Are costly or enumerable endpoints rate-limited per user or account, not only at the edge?

### Trust boundary violation

- [ ] Can tenant A address tenant B's records by ID?
- [ ] Are tiers able to reach data or services they do not need?

### Category-wide controls

- [ ] Are critical flows missing a threat model or misuse-case tests?
- [ ] Is every business rule enforced by one shared service or policy that every route to the action calls?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `amount`, `price`, `quantity`, `role`, `tenant_id`, `X-Idempotency-Key`, `rate.Limiter`, `FOR UPDATE`, `BeginTx(`, `RowsAffected(`, `status`, `nextState` |
| Python | `request.json`, `amount`, `price`, `quantity`, `tenant_id`, `Idempotency-Key`, `FOR UPDATE`, `with db.transaction`, `status` |
| PHP | `$request->input`, `amount`, `price`, `quantity`, `tenant_id`, `Idempotency-Key`, `FOR UPDATE`, `DB::transaction`, `status` |

## Common mistakes

- Trusting a hidden field, client total, or signed-in name for business decisions.
- Designing only the happy path and leaving replay, retry, and partial failure undefined.
- Adding a rate limiter at the edge but not per user or per account for sensitive actions.
- Assuming one service boundary equals tenant isolation.
- Writing use cases without the failure or abuse cases.
- Treating a design review as optional after implementation starts.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A06_2025-Insecure_Design/#list-of-mapped-cwes), fetched 2026-12-22. 39 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-73 | External Control of File Name or Path | Coverage only | - | ASVS not mapped | [cwe-73](classifications/cwe-73.md) |
| CWE-183 | Permissive List of Allowed Inputs | Coverage only | - | ASVS not mapped | [cwe-183](classifications/cwe-183.md) |
| CWE-256 | Unprotected Storage of Credentials | Coverage only | - | ASVS not mapped | [cwe-256](classifications/cwe-256.md) |
| CWE-266 | Incorrect Privilege Assignment | Coverage only | - | ASVS not mapped | [cwe-266](classifications/cwe-266.md) |
| CWE-269 | Improper Privilege Management | Coverage only | - | ASVS not mapped | [cwe-269](classifications/cwe-269.md) |
| CWE-286 | Incorrect User Management | Coverage only | - | ASVS not mapped | [cwe-286](classifications/cwe-286.md) |
| CWE-311 | Missing Encryption of Sensitive Data | Coverage only | - | ASVS not mapped | [cwe-311](classifications/cwe-311.md) |
| CWE-312 | Cleartext Storage of Sensitive Information | Coverage only | - | ASVS not mapped | [cwe-312](classifications/cwe-312.md) |
| CWE-313 | Cleartext Storage in a File or on Disk | Coverage only | - | ASVS not mapped | [cwe-313](classifications/cwe-313.md) |
| CWE-316 | Cleartext Storage of Sensitive Information in Memory | Coverage only | - | ASVS not mapped | [cwe-316](classifications/cwe-316.md) |
| CWE-362 | Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition') | Variant | Business workflow step skipped or out of order | 2.3.1 | [cwe-362](classifications/cwe-362.md) |
| CWE-382 | J2EE Bad Practices: Use of System.exit() | Coverage only | - | ASVS not mapped | [cwe-382](classifications/cwe-382.md) |
| CWE-419 | Unprotected Primary Channel | Coverage only | - | ASVS not mapped | [cwe-419](classifications/cwe-419.md) |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | Coverage only | - | ASVS not mapped | [cwe-434](classifications/cwe-434.md) |
| CWE-436 | Interpretation Conflict | Coverage only | - | ASVS not mapped | [cwe-436](classifications/cwe-436.md) |
| CWE-444 | Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling') | Coverage only | - | ASVS not mapped | [cwe-444](classifications/cwe-444.md) |
| CWE-451 | User Interface (UI) Misrepresentation of Critical Information | Coverage only | - | ASVS not mapped | [cwe-451](classifications/cwe-451.md) |
| CWE-454 | External Initialization of Trusted Variables or Data Stores | Variant | Trust boundary violation | 2.2.1 | [cwe-454](classifications/cwe-454.md) |
| CWE-472 | External Control of Assumed-Immutable Web Parameter | Variant | Client-side enforcement of a server-side control | 2.2.2 | [cwe-472](classifications/cwe-472.md) |
| CWE-501 | Trust Boundary Violation | Rule group | Trust boundary violation | 2.2.1 | [cwe-501](classifications/cwe-501.md) |
| CWE-522 | Insufficiently Protected Credentials | Coverage only | - | ASVS not mapped | [cwe-522](classifications/cwe-522.md) |
| CWE-525 | Use of Web Browser Cache Containing Sensitive Information | Coverage only | - | ASVS not mapped | [cwe-525](classifications/cwe-525.md) |
| CWE-539 | Use of Persistent Cookies Containing Sensitive Information | Coverage only | - | ASVS not mapped | [cwe-539](classifications/cwe-539.md) |
| CWE-598 | Use of GET Request Method With Sensitive Query Strings | Coverage only | - | ASVS not mapped | [cwe-598](classifications/cwe-598.md) |
| CWE-602 | Client-Side Enforcement of Server-Side Security | Rule group | Client-side enforcement of a server-side control | 2.2.2 | [cwe-602](classifications/cwe-602.md) |
| CWE-628 | Function Call with Incorrectly Specified Arguments | Coverage only | - | ASVS not mapped | [cwe-628](classifications/cwe-628.md) |
| CWE-642 | External Control of Critical State Data | Variant | Trust boundary violation | 2.2.1 | [cwe-642](classifications/cwe-642.md) |
| CWE-646 | Reliance on File Name or Extension of Externally-Supplied File | Coverage only | - | ASVS not mapped | [cwe-646](classifications/cwe-646.md) |
| CWE-653 | Insufficient Compartmentalization | Coverage only | - | ASVS not mapped | [cwe-653](classifications/cwe-653.md) |
| CWE-656 | Reliance on Security Through Obscurity | Coverage only | - | ASVS not mapped | [cwe-656](classifications/cwe-656.md) |
| CWE-657 | Violation of Secure Design Principles | Coverage only | - | ASVS not mapped | [cwe-657](classifications/cwe-657.md) |
| CWE-676 | Use of Potentially Dangerous Function | Coverage only | - | ASVS not mapped | [cwe-676](classifications/cwe-676.md) |
| CWE-693 | Protection Mechanism Failure | Coverage only | - | ASVS not mapped | [cwe-693](classifications/cwe-693.md) |
| CWE-799 | Improper Control of Interaction Frequency | Rule group | Missing rate limit or anti-automation control | 2.4.1 | [cwe-799](classifications/cwe-799.md) |
| CWE-807 | Reliance on Untrusted Inputs in a Security Decision | Variant | Client-side enforcement of a server-side control | 2.2.2 | [cwe-807](classifications/cwe-807.md) |
| CWE-841 | Improper Enforcement of Behavioral Workflow | Rule group | Business workflow step skipped or out of order | 2.3.1 | [cwe-841](classifications/cwe-841.md) |
| CWE-1021 | Improper Restriction of Rendered UI Layers or Frames | Coverage only | - | ASVS not mapped | [cwe-1021](classifications/cwe-1021.md) |
| CWE-1022 | Use of Web Link to Untrusted Target with window.opener Access | Coverage only | - | ASVS not mapped | [cwe-1022](classifications/cwe-1022.md) |
| CWE-1125 | Excessive Attack Surface | Coverage only | - | ASVS not mapped | [cwe-1125](classifications/cwe-1125.md) |
