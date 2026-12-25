# Audit Rubric

Reference for Audit mode in [../SKILL.md](../SKILL.md). The severity scale is a local reporting convention, not an OWASP score.

ASVS version referenced: 5.0.0 ([OWASP ASVS](https://asvs.owasp.org/)). The error handling and logging chapter is V16 Security Logging and Error Handling.

## Finding types

- **Confirmed finding:** the code or configuration shows the issue at a specific path. It has an ID, category, classification, severity, location, evidence, risk, fix, and test.
- **Design observation:** a missing design control or an absence that cannot be pinned to a code path. It has no ID and no severity. Report it in a separate list. It becomes a confirmed finding only after a concrete path is found.
- **Needs verification:** a question that requires evidence outside the reviewed scope. It has no ID and no severity.

## Finding fields

Every confirmed finding has all fields:

- **ID:** sequential, `F-01`, `F-02`, and so on.
- **Category:** exact identifier and title, such as `A01:2025 Broken Access Control`.
- **Classification:** `CWE-<id> · A<nn>:2025 <Category Title> · ASVS <x.y.z>`, or `CWE not mapped · A<nn>:2025 <Category Title> · ASVS not mapped` for a category-wide control. The CWE links to its file in `classifications/` under the category directory. The ASVS ID is the requirement the fix satisfies. CWE and ASVS come from the `Classification` table in the category reference; never invent them. For a CWE that is only in the category's `## CWE coverage` table, use the coverage row's ASVS or `ASVS not mapped`.
- **Severity:** Critical, High, Medium, or Low by the definitions below.
- **Location:** `path/file.go:line`, or a range when the issue spans lines.
- **Evidence:** the quoted code that shows the issue, or for an absence finding the nearest path and the search you ran.
- **Risk:** one concrete exploit sentence naming the attacker action and the outcome.
- **Fix:** the specific change to make, not a general instruction.
- **Test:** the test that proves the fix holds.

## Severity

| Severity | Definition |
|---|---|
| Critical | Unauthenticated compromise, remote code execution, or direct breach of sensitive data. |
| High | Authenticated privilege escalation, authentication bypass, injection, or exposed secret. |
| Medium | Exploitable only under a specific condition, or breaks one layer of defense in depth. |
| Low | Hardening gap with no direct exploit path shown in the current code. |

## Chat output

Report confirmed findings in chat only. Use a table, ordered by severity, then by location:

| ID | Category | Classification | Severity | Location | Issue | Fix |
|---|---|---|---|---|---|---|
| F-01 | A05:2025 Injection | `CWE-89 · A05:2025 Injection · ASVS <verified ID>` | High | `internal/handler.go:42` | Concatenated `id` into SQL; `id=1 OR 1=1` returns every order. | Use a placeholder query and validate as integer. |
| F-02 | A09:2025 Security Logging and Alerting Failures | `CWE not mapped · A09:2025 Security Logging and Alerting Failures · ASVS not mapped` | Medium | `internal/handler.go:20-30` | Failed logins are logged, but no alert hook is wired to repeated denials. | Add an alert counter and hook. |

After the table, add short details for each confirmed finding with evidence, risk, and test. Then add a `Design observations` list and a `Needs verification` list, neither with an ID or severity. Then list the categories checked with no findings.

## Evidence rules

- Quote the exact line that shows the issue. If the line cannot be pinned, the finding is not ready to report as a confirmed finding.
- For an absence finding, cite the nearest code path that should contain the control, state what is absent, and name the search you ran. Example: `routes.go:12-40` registers every route with `mux.Handle`; no rate-limit middleware is applied. If the absence cannot be located to a file or route, put it under Design observations, not confirmed findings.
- Keep design observations and needs-verification questions out of the confirmed findings table. They have no ID and no severity.
- Do not report style preferences, hypothetical risks the code does not show, or missing features the scope did not request.
- In Audit mode, do not edit code until the user selects finding IDs to fix.

## Classification files

Each CWE referenced in a category's `Classification` table has a file at `references/{category}/classifications/cwe-<id>.md`. Use these headings in every classification file:

```markdown
# CWE-<id>: <CWE title>

Source: [CWE-<id>](https://cwe.mitre.org/data/definitions/<id>.html)
Category: [A<nn>:2025 <Category Title>](../{category}.md)
ASVS: <verified ID and requirement title>

## What fails

One paragraph paraphrased from the CWE description.

## When to classify a finding here

- The evidence that places a finding under this CWE.

## Evidence to cite

- The code pattern and the line to quote.

## Fix

- The concrete change that removes the weakness.
```

## CWE coverage

Each category reference has a `## CWE coverage` table that lists every CWE on the OWASP page's `List of Mapped CWEs`. The table is a catalog, not the rule-group mapping.

Check the category's `Classification` table first. Use this table only when no rule-group row matches; match the finding's symptom to a CWE Title and prefer the row whose Rule group fits the code.

```markdown
| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | Rule group | Path traversal from request input | 5.3.2 | [cwe-22](classifications/cwe-22.md) |
| CWE-23 | Relative Path Traversal | Variant | Path traversal from request input | 5.3.2 | [cwe-23](classifications/cwe-23.md) |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | Coverage only | - | ASVS not mapped | [cwe-200](classifications/cwe-200.md) |
```

Language examples cover Go, Python, the three PHP stacks, Node.js, and Next.js for every Rule group and Variant CWE. React examples exist only for CWEs that can occur in browser code.

Status values:

- `Rule group`: the CWE is in the category's `## Classification` table and has a rule group, an audit checklist entry, and language examples for each supported stack that applies to the CWE.
- `Variant`: the CWE shares the root cause and fix of a rule-group CWE. The classification file names the primary CWE and has language examples for each supported stack that applies to the CWE. It does not add a rule group.
- `Coverage only`: no rule group covers the CWE. The classification file has a concrete fix and no examples.

For a finding that maps to a coverage-only CWE, use the row's ASVS value. If the row says `ASVS not mapped`, write `ASVS not mapped`; do not invent an ID.
