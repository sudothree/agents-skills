# A08:2025 Software or Data Integrity Failures

Source: [OWASP Top 10:2025 Software or Data Integrity Failures](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/#list-of-mapped-cwes) on this page.

## Overview

Software and data integrity failures happen when code or data from an untrusted source is treated as trusted without verification. The OWASP page describes reliance on plugins, libraries, modules, or CDNs from untrusted sources, insecure CI/CD pipelines that pull code or artifacts from untrusted places or skip signature verification, auto-updates downloaded without sufficient integrity verification, and serialized objects that an attacker can see and modify. The page places this category at a lower-level trust boundary than A03 Software Supply Chain Failures.

The page's prevention guidance:

- Use digital signatures or similar mechanisms to verify source and integrity.
- Consume dependencies only from trusted repositories, or host an internal vetted known-good repository for higher-risk environments.
- Review code and configuration changes through a gate that cannot be bypassed by the author.
- Segregate CI/CD with least-privilege access control and protect pipeline integrity.
- Do not use unsigned or unencrypted serialized data from untrusted clients without an integrity check or digital signature.

An attacker can publish a package or update from an untrusted source, or modify serialized state, and have the application accept it as authentic.

## What fails

Code or data is trusted without checking that it came from the expected source and was not altered. Examples: accepting a webhook without a signature, deserializing untrusted data into sensitive types, trusting an artifact or update without provenance, or letting CI/CD credentials or configuration be changed without review. A03 covers the upstream pipeline and dependency chain. A08 covers the boundaries where an artifact, update, or payload crosses into your system.

## When to apply

- Receiving webhooks or callbacks from a third party.
- Decoding JSON, YAML, gob, or any serialized data from an untrusted source.
- Handling updates, plugin bundles, configuration files, or release artifacts.
- Designing CI/CD so build output cannot be altered between build and deploy.
- Accepting signed documents, tokens, or messages where replay is possible.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Deserialization of untrusted data | [CWE-502](classifications/cwe-502.md) | - | 1.5.2 | Page cites no ASVS chapter; safe deserialization is V1.5. |
| Missing authenticity or integrity verification of data | [CWE-345](classifications/cwe-345.md) | [CWE-353](classifications/cwe-353.md) | 4.1.5 | Page cites no ASVS chapter; per-message signatures are V4.1.5. |
| Code or update downloaded without integrity check | [CWE-494](classifications/cwe-494.md) | - | 15.2.4 | Page cites no ASVS chapter; no dedicated update signature requirement in 5.0.0, closest is V15.2.4 dependency source and V11.6.1 signature algorithms. |
| Inclusion of functionality from an untrusted source | [CWE-829](classifications/cwe-829.md) | - | 3.6.1 | Page cites no ASVS chapter; external resource integrity is V3.6.1. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/#list-of-mapped-cwes) on the OWASP page. The page cites no ASVS chapter; ASVS IDs are taken directly from OWASP ASVS 5.0.0.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Verify integrity and provenance with a digital signature or an HMAC keyed off a shared secret, over the exact bytes received.
- Compare signatures in constant time, and check the expected algorithm, key, and source.
- Reject stale messages with a timestamp or nonce check to prevent replay.
- Consume libraries and tooling only from trusted repositories.
- Review code and configuration changes through a gate that cannot be bypassed by the author.
- Segregate the CI/CD pipeline with its own identity and least-privilege credentials.
- Never accept unsigned or unencrypted serialized data from untrusted clients without an integrity check.
- Keep deserialization types explicit and narrow.
- Verify webhooks and signed callbacks over the exact raw body before decoding.
- Verify release artifacts and updates before executing or installing them.

## Rules

### Deserialization of untrusted data

- Keep deserialization types explicit and narrow. Do not decode attacker input into types that carry behavior or privileged fields.
- Decode untrusted data into a narrow type with known fields. Do not trust a polymorphic type or an untyped map.
- Bound the input size before decoding.

### Missing authenticity or integrity verification of data

- Verify integrity and provenance with a digital signature or an HMAC keyed off the shared secret, over the exact bytes received.
- Compare signatures in constant time, and check the expected algorithm, key, and source.
- Reject stale messages with a timestamp or nonce check to prevent replay.
- Verify webhooks and signed callbacks with an HMAC or signature over the exact raw body before decoding; reject a missing or invalid signature.
- Never accept unsigned or unencrypted serialized data from untrusted clients without an integrity check.

### Code or update downloaded without integrity check

- Run build-time downloads only through pinned checksums or signatures; never pipe a remote script to a shell with a download command.
- Verify release artifacts and updates with a signature or pinned SHA-256 checksum before executing or installing them.

### Inclusion of functionality from an untrusted source

- Consume libraries and tooling only from trusted repositories, or host an internal vetted known-good repository for higher-risk environments.
- Review code and configuration changes through a pull request or equivalent gate that cannot be bypassed by the author.
- Segregate the CI/CD pipeline with its own identity, least-privilege credentials, and configuration that protects code integrity from build through deploy.

## During coding checklist

- [ ] Does every inbound webhook or signed payload verify a signature or HMAC over the raw body?
- [ ] Is the comparison constant-time, and is replay rejected by timestamp or nonce?
- [ ] Is deserialized input bounded in size and mapped to a narrow type?
- [ ] Are release artifacts or updates verified before use?
- [ ] Are CI/CD config changes and secrets protected by review and least privilege?
- [ ] Is there a negative test for a modified payload and a stale timestamp?

## Language notes

### Go

- Use `hmac.New` and `hmac.Equal` over the raw body.
- Decode with `json.Decoder` and `DisallowUnknownFields`, and limit the body with `io.LimitReader` or `http.MaxBytesReader`.
- Do not decode untrusted input into `interface{}`, `map[string]any`, or `gob`.
- Verify release artifacts with a pinned SHA-256 checksum or `cosign verify`.
- Avoid `go install ...@latest` in build steps that run in production.

### Python

- Use `hmac.new` and `hmac.compare_digest` over `request.get_data()`.
- Use a `pydantic` model with `extra="forbid"` and bounded fields.
- Do not use `pickle.loads` or `yaml.load` on untrusted input. Use `yaml.safe_load`.
- Verify downloads with a pinned hash or signature.

### PHP

- Use `hash_hmac('sha256', $rawBody, $secret)` and `hash_equals`.
- Read the raw body with `file_get_contents('php://input')` or `$request->getContent()`.
- Do not use `unserialize` on request data. Use `json_decode` with a depth limit and narrow validation.
- Verify release artifacts with a pinned SHA-256 checksum or a signature.
- Laravel uses `Request::getContent()`. Symfony uses `Request::getContent()`.

### JavaScript

- Node.js and Next.js verify webhook HMAC over the raw body with a timestamp window and replay rejection, and parse JSON only with a schema allowlist.
- React loads third-party scripts with Subresource Integrity or self-hosts them; check `event.origin` and `event.source` before trusting `postMessage`.
- Do not evaluate or deserialize untrusted data into executable code; avoid untrusted `import()` URLs.
- Use signed or checksummed artifacts and pin package integrity in the lockfile.

## Go example

[A08 Go example](../../examples/go/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): a webhook handler that decodes and trusts the body, paired with raw-body HMAC verification, a replay window, and bounded decoding.

## Python example

[A08 Python example](../../examples/python/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): a webhook that `pickle.loads` the request body, paired with raw-body HMAC verification, replay window, and a narrow pydantic model.

## PHP examples

- [A08 Vanilla PHP example](../../examples/php/vanilla/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): a webhook that `unserialize`s the request body, paired with raw-body HMAC verification, a replay window, bounded decoding, and narrow validation.
- [A08 Laravel example](../../examples/php/laravel/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): a webhook that `unserialize`s the request body, paired with raw-body HMAC verification, a replay window, bounded decoding, and narrow validation.
- [A08 Symfony example](../../examples/php/symfony/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): a webhook that `unserialize`s the request body, paired with raw-body HMAC verification, a replay window, bounded decoding, and narrow validation.

## JavaScript examples

- [A08 Node.js example](../../examples/javascript/node/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): an unsigned webhook body and unsafe parsing, paired with raw-body HMAC, replay window, and schema validation.
- [A08 Next.js example](../../examples/javascript/nextjs/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): an unverified webhook or route body in Next.js, paired with HMAC verification, timestamp window, and bounded parsing.
- [A08 React example](../../examples/javascript/react/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md): a third-party script without SRI and a `postMessage` without origin checks, paired with SRI and an origin allowlist.

## Audit checklist

### Deserialization of untrusted data

- [ ] Is a native or polymorphic serialization format decoded from untrusted input?
- [ ] Is untrusted data decoded into a narrow type, never into an untyped map or a type with behavior?
- [ ] Is the decoded input bounded in size?

### Missing authenticity or integrity verification of data

- [ ] Does any handler decode a webhook or callback body without signature verification?
- [ ] Are signatures compared with `==` or checked after parsing a different field?
- [ ] Is replay protection present for signed requests?
- [ ] Does every webhook or callback verify HMAC over the raw body before decoding and reject a missing signature?

### Code or update downloaded without integrity check

- [ ] Are update or artifact downloads verified against a checksum or signature?
- [ ] Do build scripts avoid downloading and piping a remote script to a shell?
- [ ] Are release or update artifacts verified by signature or checksum before execution or installation?

### Inclusion of functionality from an untrusted source

- [ ] Can CI/CD files or secrets be changed without review or with broad tokens?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `json.Unmarshal`, `json.NewDecoder`, `yaml.Unmarshal`, `gob.NewDecoder`, `interface{}`, `map[string]any`, `hmac.New`, `hmac.Equal`, `io.ReadAll`, `cosign verify`, `go install .*@latest` |
| Python | `pickle.loads`, `yaml.load`, `json.loads`, `hmac.compare_digest`, `request.data`, `request.get_data`, `pydantic`, `BaseModel`, `extra=`, `subprocess` |
| PHP | `unserialize(`, `json_decode(`, `hash_hmac`, `hash_equals`, `php://input`, `$request->getContent`, `shell_exec`, `curl .*|.*sh` |

## Common mistakes

- Verifying a signature after decoding into a struct and re-marshaling, which changes bytes.
- Comparing a signature with `==` instead of a constant-time comparison.
- Fetching the webhook secret after the request instead of from configuration.
- Decoding into an untyped map and trusting field presence for authorization.
- Signing an artifact but storing the key beside it or letting CI read secrets it does not need.
- Passing along a release hash that was generated in the same untrusted step that built it.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/#list-of-mapped-cwes), fetched 2026-12-22. 14 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-345 | Insufficient Verification of Data Authenticity | Rule group | Missing authenticity or integrity verification of data | 4.1.5 | [cwe-345](classifications/cwe-345.md) |
| CWE-353 | Missing Support for Integrity Check | Rule group | Missing authenticity or integrity verification of data | 4.1.5 | [cwe-353](classifications/cwe-353.md) |
| CWE-426 | Untrusted Search Path | Coverage only | - | ASVS not mapped | [cwe-426](classifications/cwe-426.md) |
| CWE-427 | Uncontrolled Search Path Element | Coverage only | - | ASVS not mapped | [cwe-427](classifications/cwe-427.md) |
| CWE-494 | Download of Code Without Integrity Check | Rule group | Code or update downloaded without integrity check | 15.2.4 | [cwe-494](classifications/cwe-494.md) |
| CWE-502 | Deserialization of Untrusted Data | Rule group | Deserialization of untrusted data | 1.5.2 | [cwe-502](classifications/cwe-502.md) |
| CWE-506 | Embedded Malicious Code | Coverage only | - | ASVS not mapped | [cwe-506](classifications/cwe-506.md) |
| CWE-509 | Replicating Malicious Code (Virus or Worm) | Coverage only | - | ASVS not mapped | [cwe-509](classifications/cwe-509.md) |
| CWE-565 | Reliance on Cookies without Validation and Integrity Checking | Variant | Missing authenticity or integrity verification of data | 4.1.5 | [cwe-565](classifications/cwe-565.md) |
| CWE-784 | Reliance on Cookies without Validation and Integrity Checking in a Security Decision | Variant | Missing authenticity or integrity verification of data | 4.1.5 | [cwe-784](classifications/cwe-784.md) |
| CWE-829 | Inclusion of Functionality from Untrusted Control Sphere | Rule group | Inclusion of functionality from an untrusted source | 3.6.1 | [cwe-829](classifications/cwe-829.md) |
| CWE-830 | Inclusion of Web Functionality from an Untrusted Source | Variant | Inclusion of functionality from an untrusted source | 3.6.1 | [cwe-830](classifications/cwe-830.md) |
| CWE-915 | Improperly Controlled Modification of Dynamically-Determined Object Attributes | Coverage only | - | ASVS not mapped | [cwe-915](classifications/cwe-915.md) |
| CWE-926 | Improper Export of Android Application Components | Coverage only | - | ASVS not mapped | [cwe-926](classifications/cwe-926.md) |
