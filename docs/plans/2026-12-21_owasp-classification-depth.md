# OWASP Classification and Category Depth Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restructure `references/` into one directory per category with a classification file per CWE, give every audit finding a classification line that names its CWE, its OWASP 2025 category, and its ASVS requirement, and deepen all ten categories (A01 to A10) with rules, checklists, grep hints, and Go examples.

**Target hierarchy:**

```text
references/
├── audit-rubric.md
├── {category}/
│   ├── {category}.md
│   └── classifications/
│       └── {classification_CWE}.md
├── a01-broken-access-control/
│   ├── a01-broken-access-control.md
│   └── classifications/
│       ├── cwe-22.md
│       └── cwe-639.md
...
└── a10-mishandling-of-exceptional-conditions/
    ├── a10-mishandling-of-exceptional-conditions.md
    └── classifications/
        ├── cwe-476.md
        └── cwe-248.md
```

`{category}` keeps the existing file slug, such as `a01-broken-access-control`. `{classification_CWE}` is the lowercase CWE ID, such as `cwe-476`. `audit-rubric.md` stays at the root of `references/`.

**Sources (one per category, all fetched and reachable):**

| Category | OWASP 2025 page | ASVS chapter the page cites |
|---|---|---|
| A01 | https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/ | V8 Authorization |
| A02 | https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/ | V13 Configuration |
| A03 | https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/ | V15 Secure Coding and Architecture, V1 Architecture, design and threat modelling |
| A04 | https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/ | V11 Cryptography, V12 Secure Communication, V14 Data Protection |
| A05 | https://top10.owasp.org/2025/A05_2025-Injection/ | V5 Input Validation and Encoding |
| A06 | https://top10.owasp.org/2025/A06_2025-Insecure_Design/ | none cited on the page |
| A07 | https://top10.owasp.org/2025/A07_2025-Authentication_Failures/ | none cited on the page |
| A08 | https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/ | none cited on the page |
| A09 | https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/ | V16 Security Logging and Error Handling |
| A10 | https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/ | V16.5 Error Handling |

These URLs and chapter names come from the fetched pages on 2026-12-21. The executor re-checks each URL before editing the category file.

**Architecture:** Task 1 moves the ten category references into per-category directories and updates every inbound link. Task 2 defines the classification format in `references/audit-rubric.md` and the shape of a classification file. Task 3 fixes the verified CWE and ASVS record for every category before any content is edited. Each of the ten category tasks then updates `references/{category}/{category}.md` and creates the selected `references/{category}/classifications/{classification_CWE}.md` files for that category.

**Tech Stack:** Markdown and the existing Go example files. Sources: OWASP Top 10:2025 pages (`https://top10.owasp.org/2025/`), the CWE catalog (`https://cwe.mitre.org/`), and OWASP ASVS (`https://owasp.org/www-project-application-security-verification-standard/`). No code is executed and no Go module is added.

**Spec:** `AGENTS.md` (sections 1, 5, 6), `SKILL.md`, `references/audit-rubric.md`, the ten `references/{category}/{category}.md` files, the ten `examples/go/a*.md` files, and the user's requested format `CWE-476 · A10:2025 Mishandling of Exceptional Conditions · ASVS 16.5.1`.

## Global Constraints

- Classification format: `CWE-<id> · A<nn>:2025 <Category Title> · ASVS <x.y.z>`. The separator is ` · ` (space, middle dot, space), as in the user's example.
- Category file path: `references/{category}/{category}.md`. Category directory name equals the file slug without `.md`, for example `references/a01-broken-access-control/a01-broken-access-control.md`.
- Classification file path: `references/{category}/classifications/cwe-<id>.md`, lowercase, for example `references/a10-mishandling-of-exceptional-conditions/classifications/cwe-476.md`.
- Every link to a category file from `SKILL.md`, `README.md`, `AGENTS.md`, or a category file uses the new nested path. Links inside a category file to its examples use `../../examples/...`; links to its classifications use `classifications/cwe-<id>.md`.
- Every CWE ID is checked on `cwe.mitre.org` for ID and title and is present in the category's `List of Mapped CWEs` on its OWASP 2025 page before it is written. Drop any ID that does not appear on the category page's mapped list.
- The source line in each category reference cites the OWASP 2025 page URL. Do not cite a URL that was not fetched, and do not add an OWASP fact that is not on that page.
- The page's Background, Description, How to prevent, and Example attack scenarios are the reference for the category Overview and the classification files. Paraphrase them; do not copy score tables, incidence rates, or CVE counts into the skill.
- Where the page cites an ASVS chapter, the ASVS IDs are chosen from that chapter and verified against the ASVS source. A06, A07, and A08 do not cite ASVS on their pages, so their ASVS IDs come from the ASVS source directly and are marked as such in the file.
- Every ASVS ID is checked against the ASVS source for the version recorded in `references/audit-rubric.md`. An ID that cannot be checked is left out.
- Each rule group gets one primary CWE and up to two secondary CWEs. Create one classification file per CWE selected for that category.
- Prose follows `antislop` and `antislop-copywriting`: no em dashes, no buzzwords, no invented facts.
- Go code follows `antislop-code`: comments only where intent or a constraint is not visible from the code.
- Go examples keep the existing `Vulnerable`, `Fixed`, `Why it is fixed`, `Test idea` headings, and stay in `examples/go/`.
- Do not edit files under `.commandcode/taste/`.
- Do not commit or push until the user asks.

## Review Focus

- A link left on the old flat path `references/a01-broken-access-control.md` after the move, in `SKILL.md`, `README.md`, `AGENTS.md`, or a category file.
- A classification file whose CWE title differs from the `cwe.mitre.org` title.
- A rule group that links to a classification file that was not created, or a classification file that no rule group links to.
- An ASVS ID that points to a different requirement than the rule it supports.
- A fixed Go example that still panics on the input it claims to handle.
- A category file whose relative link to `examples/go/` still uses `../examples/...` after the move.
- A finding whose CWE does not match the quoted evidence.

## File Structure

- Create: `references/a01-broken-access-control/` through `references/a10-mishandling-of-exceptional-conditions/` (ten directories)
- Move: `references/a01-broken-access-control.md` through `references/a10-mishandling-of-exceptional-conditions.md` to `references/{category}/{category}.md`
- Create: `references/{category}/classifications/cwe-<id>.md` for each CWE selected per category
- Modify: `references/audit-rubric.md` (classification field, table column, ASVS version line, classification file link)
- Modify: `SKILL.md` (router links, Audit mode classification step, references slug note)
- Modify: `README.md` (layout block, category table links, usage sentence)
- Modify: `AGENTS.md` (paths in section 2 and section 5)
- Modify: `examples/go/a01-...md` through `examples/go/a10-...md` (ten files, new depth pair)
- Modify: `CHANGELOG.md` (Unreleased entry)

---

### Task 1: Restructure `references/` into per-category directories and update all links

**Files:**
- Create: ten `references/{category}/` directories
- Move: ten `references/a*.md` category files into `references/{category}/{category}.md`
- Modify: `SKILL.md`
- Modify: `README.md`
- Modify: `AGENTS.md`
- Modify: the moved category files where they link to examples

**Interfaces:**
- Consumes: current flat paths and the link inventory from the grep in Step 1.
- Produces: the nested layout that Tasks 3 to 13 write into. No file content changes in this task except link targets.

- [ ] **Step 1: Inventory every reference path before moving**

Run: `grep -rn "references/a" SKILL.md README.md AGENTS.md references/ examples/`
Expected: the full list of links and path mentions to update.

- [ ] **Step 2: Move the ten category files**

For each category in A01 to A10, move `references/{category}.md` to `references/{category}/{category}.md`, for example:

```bash
for f in references/a[0-9][0-9]-*.md; do
  name=$(basename "$f" .md)
  mkdir -p "references/$name"
  git mv "$f" "references/$name/$name.md"
done
```

`references/audit-rubric.md` stays at the root. The glob matches only `a01` to `a10` files, not `audit-rubric.md`.

- [ ] **Step 3: Update links in SKILL.md**

In the category router table, change each link from `references/{category}.md` to `references/{category}/{category}.md`. Do not change the router `Read when` text. The audit rubric link stays `references/audit-rubric.md`.

- [ ] **Step 4: Update links in README.md**

Change each category table link in the `Rules and checklist` column to the nested path. Leave the example links under `examples/` unchanged. Update the layout block line for `references/` to show `{category}/{category}.md` and `{category}/classifications/`.

- [ ] **Step 5: Update paths in AGENTS.md**

In section 2, update the category references path range and the reading order. In section 5 step 1, update the path to the nested category file. Do not change the rest of the document.

- [ ] **Step 6: Update links inside the moved category files**

Each moved file is now two levels below the repo root. Change links to examples from `../examples/...` to `../../examples/...`. Check for links to other `references/` files and update them to `../{category}/{category}.md` or `../audit-rubric.md` as appropriate.

- [ ] **Step 7: Verify no flat path remains**

Run: `grep -rn "references/a[0-9][0-9]-[a-z-]*\.md" SKILL.md README.md AGENTS.md references/ examples/`
Expected: no output.

---

### Task 2: Define the classification format and classification file shape

**Files:**
- Modify: `references/audit-rubric.md`
- Modify: `SKILL.md`

**Interfaces:**
- Consumes: the `Finding fields` list and `Chat output` table in `references/audit-rubric.md`.
- Produces: the `Classification` finding field, the table column, the classification file template, and the `ASVS version referenced` line. Tasks 3 to 13 use these.

- [ ] **Step 1: Record the ASVS version**

Open the ASVS project page and record the current stable version and the chapter covering error handling and logging. Add one line to the rubric: `ASVS version referenced: <version> (<source URL>)`.

- [ ] **Step 2: Add the finding field**

In `references/audit-rubric.md`, add after `**Category:**`:

```markdown
- **Classification:** `CWE-<id> · A<nn>:2025 <Category Title> · ASVS <x.y.z>`. The CWE links to its file in `classifications/` under the category directory. The ASVS ID is the requirement the fix satisfies. Both come from the `Classification` table in the category reference.
```

- [ ] **Step 3: Add the table column**

Add a `Classification` column between `Category` and `Severity` in the chat table. Update the example row to use `CWE-89 · A05:2025 Injection · ASVS <verified ID>`.

- [ ] **Step 4: Define the classification file template**

Add a `## Classification files` section to `references/audit-rubric.md` with this shape. The executor uses the same headings in every classification file:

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

- [ ] **Step 5: Update SKILL.md Audit mode**

In `SKILL.md` Audit mode step 3, add: "Each finding carries the classification from the category reference's `Classification` table and links to its CWE file under `classifications/`." In the note below the category router, state the layout `references/{category}/{category}.md` with `classifications/cwe-<id>.md`.

- [ ] **Step 6: Verify**

Run: `grep -n "Classification" references/audit-rubric.md SKILL.md`
Expected: a match in each file, and the table header in `audit-rubric.md` contains `Classification`.

---

### Task 3: Build the verified CWE and ASVS record for all ten categories

**Files:**
- Create: none. The record lives in the session scratchpad and is copied into category files and classification files in Tasks 4 to 13.

**Interfaces:**
- Consumes: each OWASP category page URL from the Sources table, the CWE catalog, and the ASVS version from Task 2.
- Produces: one record per category with the page URL, the verified CWE IDs from the page's `List of Mapped CWEs`, the ASVS IDs, the classification file list for that category, and the page sections to paraphrase for the Overview.

- [ ] **Step 1: Re-check the ten page URLs**

Fetch each URL in the Sources table and confirm status 200 and the expected category title. Note the `List of Mapped CWEs` and the References section, including any ASVS chapter cited.

- [ ] **Step 2: Choose and check the CWE IDs from the mapped list**

For each rule group, pick one primary CWE and up to two secondary CWEs from that category's mapped list. Confirm each ID and title on `cwe.mitre.org` and that the ID appears on the category page. Drop an ID that fails either check. Candidate CWEs from the fetched lists:

| Category | Candidate CWEs from the page list |
|---|---|
| A01 | CWE-639 Authorization Bypass Through User-Controlled Key, CWE-22 Path Traversal, CWE-862 Missing Authorization, CWE-601 Open Redirect, CWE-918 SSRF, CWE-1275 Sensitive Cookie with Improper SameSite Attribute, CWE-425 Direct Request, CWE-566 Authorization Bypass Through User-Controlled SQL Primary Key |
| A02 | CWE-16 Configuration, CWE-489 Active Debug Code, CWE-1004 cookie without HttpOnly, CWE-942 Permissive Cross-domain Policy, CWE-611 XXE, CWE-260 password in config file |
| A03 | CWE-1104 Unmaintained Third Party Components, CWE-1395 Dependency on Vulnerable Third-Party Component, CWE-477 Use of Obsolete Function, CWE-1357 Insufficiently Trustworthy Component, CWE-1329 Not Updateable |
| A04 | CWE-327 Broken or Risky Cryptographic Algorithm, CWE-328 Reversible One-Way Hash, CWE-338 Weak PRNG, CWE-759 Hash without a Salt, CWE-916 Insufficient Computational Effort, CWE-321 Hard-coded Cryptographic Key, CWE-323 Reusing a Nonce, CWE-296 Certificate Chain of Trust |
| A05 | CWE-89 SQL Injection, CWE-79 Cross-site Scripting, CWE-78 OS Command Injection, CWE-90 LDAP Injection, CWE-643 XPath Injection, CWE-917 Expression Language Injection, CWE-20 Improper Input Validation |
| A06 | CWE-602 Client-Side Enforcement of Server-Side Security, CWE-799 Improper Control of Interaction Frequency, CWE-841 Improper Enforcement of Behavioral Workflow, CWE-436 Interpretation Conflict, CWE-807 Reliance on Untrusted Inputs in a Security Decision, CWE-269 Improper Privilege Management |
| A07 | CWE-287 Improper Authentication, CWE-306 Missing Authentication for Critical Function, CWE-307 Improper Restriction of Excessive Authentication Attempts, CWE-384 Session Fixation, CWE-613 Insufficient Session Expiration, CWE-798 Hard-coded Credentials, CWE-521 Weak Password Requirements, CWE-640 Weak Password Recovery Mechanism |
| A08 | CWE-502 Deserialization of Untrusted Data, CWE-345 Insufficient Verification of Data Authenticity, CWE-353 Missing Support for Integrity Check, CWE-494 Download of Code Without Integrity Check, CWE-829 Inclusion of Functionality from Untrusted Control Sphere, CWE-915 Mass Assignment |
| A09 | CWE-117 Improper Output Neutralization for Logs, CWE-532 Insertion of Sensitive Information into Log File, CWE-778 Insufficient Logging, CWE-223 Omission of Security-relevant Information |
| A10 | CWE-209 Generation of Error Message Containing Sensitive Information, CWE-234 Failure to Handle Missing Parameter, CWE-248 Uncaught Exception, CWE-476 NULL Pointer Dereference, CWE-636 Not Failing Securely, CWE-754 Improper Check for Unusual or Exceptional Conditions, CWE-755 Improper Handling of Exceptional Conditions |

The A01 page covers CORS misconfiguration in its Description and How to prevent, but CWE-942 appears only on the A02 mapped list. Cite CWE-942 under A02 only, and describe the A01 CORS issue without a CWE ID.

- [ ] **Step 3: Choose and check the ASVS IDs**

For each rule group, pick the ASVS requirement the fix satisfies. Start from the ASVS chapter the page cites in the Sources table. For A06, A07, and A08, which cite no chapter on the page, choose from the ASVS source and note that the page did not cite it. Confirm each ID and wording in the ASVS source for the version from Task 2.

- [ ] **Step 4: Note the description material per category**

From each page, record the page title, the Background line, the Description points, the How to prevent points, and one Example attack scenario that fits web handlers. Do not record the score table rows or CVE counts.

- [ ] **Step 5: Fix the classification file list per category**

List the exact `cwe-<id>.md` files to create per category. The list is the union of primary and secondary CWEs used in that category's rule groups. A CWE mapped to two categories gets a file in each category directory, each linking to its own category.

- [ ] **Step 6: Confirm coverage**

Expected: ten categories, each with at least three rule groups, every row filled or marked "drop", and one classification file entry per kept CWE. A "drop" row is not written into any file.

---

### Tasks 4 to 13: Depth pass and classification files per category

One task per category, in order: A01, A02, A03, A04, A05, A06, A07, A08, A09, A10. Each task makes the same seven changes. The shape is written once here, and each task then lists its focus and source URL.

**Shape of each task:**

- [ ] **Step 1: Confirm the source line** in `references/{category}/{category}.md` cites the OWASP 2025 page URL from the Sources table. The `Source:` line already exists, so extend it only when the URL is missing or differs. Under it, add one line: `Mapped CWEs: List of Mapped CWEs on this page.`
- [ ] **Step 2: Expand the category description** under a new `## Overview` section before `## What fails`. Paraphrase the page's Background, Description, How to prevent, and one Example attack scenario in the skill's voice. Keep it to a short paragraph plus the prevention points, and do not copy score numbers or CVE counts.
- [ ] **Step 3: Add the `## Classification` table** before `## Rules`. Columns: `Rule group | Primary CWE | Secondary CWEs | ASVS | Notes`. Link each CWE cell to its file, for example `[CWE-476](classifications/cwe-476.md)`. Fill only from the Task 3 record, and add one line under the table naming the page's `List of Mapped CWEs` as the source.
- [ ] **Step 4: Create the classification files** in `references/{category}/classifications/cwe-<id>.md`, one per CWE in that category's table, using the Task 2 template and the Task 3 record. Each file links back to `../{category}.md` and names its ASVS ID.
- [ ] **Step 5: Add depth bullets to `## Rules` and matching items to `## Audit checklist`.** One bullet per new failure mode, one `- [ ]` checklist item per bullet, and the Go tokens in the grep hints that expose the failure modes.
- [ ] **Step 6: Add one depth pair to `examples/go/{category}.md`.** A vulnerable snippet and a fixed snippet for one depth bullet, followed by `Why it is fixed` and `Test idea`. The fixed code has no `_ =` and adds no dependency.
- [ ] **Step 7: Verify the category directory.** Run `test -f references/{category}/{category}.md`, `grep -c "## Classification" references/{category}/{category}.md` expecting `1`, `grep -c "## Overview"`, and check every `classifications/cwe-*.md` link in the category file resolves. Expected: all checks pass.

**Category focus for each task:**

- [ ] **Task 4, A01 Broken Access Control** (source: https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/): ownership on every record read or write, path traversal from request input in `filepath.Join`, redirect targets from request input, CORS origin reflection, and an authorization check missing on a second route. Prevention points for the Overview: deny by default, one access-control mechanism reused across the app, record ownership in the model, no directory listing, log access-control failures, rate limits, session invalidation on logout, and short-lived JWTs.
- [ ] **Task 5, A02 Security Misconfiguration** (source: https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/): `http.Server` without read and write timeouts, debug or pprof endpoints on the public mux, default credentials in config, permissive CORS with credentials, and `http.FileServer` over a broad root. Prevention points: a repeatable hardening process, identical config across environments with different credentials, a minimal platform, a patching cycle, review of cloud storage permissions, security headers, and automated configuration checks.
- [ ] **Task 6, A03 Software Supply Chain Failures** (source: https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/): `replace` directives pointing at local or unverified paths, `go.sum` drift, `-mod=mod` in CI, container base images tagged `latest`, and third-party CI actions pinned to a branch instead of a commit SHA. Prevention points: an SBOM covering transitive dependencies, continuous inventory and vulnerability monitoring, components from official sources over secure links, pinned versions, staged rollouts, change tracking for CI/CD and repositories, and hardening of build and artifact systems.
- [ ] **Task 7, A04 Cryptographic Failures** (source: https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/): `math/rand` for tokens or keys, `crypto/md5` or `crypto/sha1` for password storage, `tls.Config{InsecureSkipVerify: true}`, a constant nonce for AES-GCM, and secret comparison with `==` instead of `subtle.ConstantTimeCompare`. Prevention points: classify data, encrypt at rest and in transit, TLS 1.2 or better with HSTS, no caching of sensitive responses, adaptive password hashing (Argon2, scrypt, PBKDF2), unique IVs or nonces per key, authenticated encryption, and CSPRNG without a predictable seed.
- [ ] **Task 8, A05 Injection** (source: https://top10.owasp.org/2025/A05_2025-Injection/): `fmt.Sprintf` into SQL, `exec.Command("sh", "-c", ...)` with request input, `template.HTML` on user input, `text/template` used for HTML, and LDAP or XPath filters built by concatenation. Prevention points: keep data separate from queries with a safe API, use parameterized queries or an ORM, add positive server-side validation, and note that table and column names cannot be parameterized.
- [ ] **Task 9, A06 Insecure Design** (source: https://top10.owasp.org/2025/A06_2025-Insecure_Design/): a business rule enforced in one handler while a second route skips it, no rate limit on an enumerable or costly endpoint, a quota check outside the transaction that changes the balance, and a state change that accepts any transition named in request input. Prevention points: a secure development lifecycle, threat modeling for auth, access control, business logic, and key flows, plausibility checks at every tier, misuse cases, and tenant segregation by design.
- [ ] **Task 10, A07 Authentication Failures** (source: https://top10.owasp.org/2025/A07_2025-Authentication_Failures/): token checks without audience or issuer, reset tokens without expiry or single use, login responses that reveal account existence, session IDs not regenerated after login, and `jwt` parsing that accepts `alg: none` when no key function is set. Prevention points: MFA, no default credentials, checks against weak and breached passwords, NIST 800-63b password policy, account-enumeration-safe messages, failed-login limits, a new session ID after login, and JWT `aud`, `iss`, and scope checks.
- [ ] **Task 11, A08 Software or Data Integrity Failures** (source: https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/): untrusted data decoded into `interface{}` followed by a type switch with no default, webhook handlers that skip HMAC verification, build scripts that run `curl | sh` without a checksum, and update artifacts used without signature verification. Prevention points: digital signatures on software and data, dependencies from trusted repositories, review of code and config changes, CI/CD segregation and access control, and integrity checks on serialized data from untrusted clients.
- [ ] **Task 12, A09 Security Logging and Alerting Failures** (source: https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/): log calls that include `Authorization` headers or passwords, `log.Printf` with unescaped user input (log injection), login or access-denied paths with no log line, and error returns with no security event. Prevention points: log login, access-control, and input-validation failures with user context, log both success and failure of security controls, encode log data, use an audit trail with integrity controls, and alert on suspicious patterns.
- [ ] **Task 13, A10 Mishandling of Exceptional Conditions** (source: https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/): nil dereference of a lookup result before a nil check (CWE-476), a single-value type assertion on interface input that reaches the top-level handler (CWE-248), `return nil, nil` consumed by a dereferencing caller, a write to a nil map, index out of range from request input, and `recover()` that returns 200. The Go depth pair shows `FindInvoice` returning `(*Invoice, error)` read without a nil check, and `payload["amount"].(float64)` without `, ok`. This task creates `references/a10-mishandling-of-exceptional-conditions/classifications/cwe-476.md` and `cwe-248.md`. Prevention points: catch errors where they occur, a global exception handler, centralized error handling, rollback of partial transactions, strict input validation, rate limits and resource quotas, and monitoring of repeated errors with alerts. This is the worked case from the user's question.

---

### Task 14: Update README usage and CHANGELOG

**Files:**
- Modify: `README.md`
- Modify: `CHANGELOG.md`

**Interfaces:**
- Consumes: the finished category set from Tasks 4 to 13.
- Produces: a usage sentence about classification and an Unreleased changelog entry.

- [ ] **Step 1: Add the classification sentence**

Under `**Audit mode**` in `README.md` Usage, add: "Each finding includes a classification: the CWE, the OWASP 2025 category, and the ASVS requirement, with the CWE linked to its classification file."

- [ ] **Step 2: Add an Unreleased changelog entry**

Under `## [Unreleased]` in `CHANGELOG.md`, add `### Added` for classification files and `### Changed` for the `references/{category}/` layout.

- [ ] **Step 3: Verify links**

Confirm each link in the README category table resolves to an existing file under `references/` or `examples/`.

---

### Task 15: Full verification and report

**Files:**
- Read only: `SKILL.md`, `README.md`, `AGENTS.md`, `CHANGELOG.md`, `references/**/*.md`, `examples/go/*.md`

- [ ] **Step 1: Frontmatter**

Run: `head -4 SKILL.md`
Expected: `name: owasp-top-ten`.

- [ ] **Step 2: Category layout and classification files exist**

Run: `for f in references/a*-*/*.md; do cat=$(dirname "$f"); base=$(basename "$f"); test "$base" = "$(basename "$cat").md" || echo "unexpected layout: $f"; test -d "$cat/classifications" || echo "missing classifications dir: $cat"; done`
Expected: no output, and each `classifications/` directory has at least one `cwe-*.md` file.

- [ ] **Step 3: Every classification link resolves**

Run: `grep -rhoE "classifications/cwe-[0-9]+\.md" references/a*-*/*.md | sort -u` and check each target exists under its own category directory.
Expected: no broken classification link.

- [ ] **Step 4: Every category file has an Overview and a Classification section**

Run: `for f in references/a*-*/*.md; do grep -q "## Overview" "$f" || echo "missing overview: $f"; grep -q "## Classification" "$f" || echo "missing classification: $f"; grep -q "top10.owasp.org/2025/" "$f" || echo "missing source: $f"; done`
Expected: no output.

- [ ] **Step 5: No old flat reference path remains**

Run: `grep -rn "references/a[0-9][0-9]-[a-z-]*\.md" SKILL.md README.md AGENTS.md references/ examples/`
Expected: no output.

- [ ] **Step 6: Relative links resolve**

Check each link target in `SKILL.md`, `README.md`, and `references/**/*.md` against the file system, resolving each path from the file's own directory. Expected: no broken link.

- [ ] **Step 7: No em dashes in changed files**

Run: `grep -n "—" SKILL.md README.md AGENTS.md CHANGELOG.md references/**/*.md examples/go/*.md`
Expected: no output.

- [ ] **Step 8: Every CWE and ASVS ID traces to its source**

Run: `grep -rhoE "CWE-[0-9]+|ASVS [0-9.]+" references/**/*.md | sort -u`
Expected: every CWE appears on the mapped list of the category page its directory belongs to, and every ASVS ID appears in the Task 3 record.

- [ ] **Step 9: Report per category**

Report one table: category, overview added, classification files created, depth bullets added, Go pair added. Do not report completion without that table.

---

## Open questions for the reviewer

- Which ASVS version is the reference: the stable version recorded in Task 2, or a version the team already uses?
- Should each category get a classification file for every CWE on its `List of Mapped CWEs`, or only for the CWEs selected in the `Classification` table? This plan creates files for the selected CWEs only.
- For the A10 Go example, should the new nil-pointer pair sit next to the existing `PayInvoice` example or replace it?
