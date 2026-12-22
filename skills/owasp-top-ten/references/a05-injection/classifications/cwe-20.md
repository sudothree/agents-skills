# CWE-20: Improper Input Validation

Source: [CWE-20](https://cwe.mitre.org/data/definitions/20.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

The product receives input but does not validate, or validates incorrectly, that the input has the properties needed to process it safely. A type, length, format, or range check is missing, or it runs on the client only, so a malformed value is accepted and reaches later processing where it changes behaviour.

## When to classify a finding here

- A request field, header, cookie, or uploaded file is used with no server-side check on type, length, format, or allowed characters.
- The only validation is in browser-side code or in a form attribute, and the handler trusts the value.
- Validation coerces instead of rejecting: a bad value is cast, truncated, or defaulted and then used.

## Evidence to cite

- The handler and the field, at `file:line`.
- The missing or partial check, and the sink that consumes the unvalidated value.

## Fix

- Validate on the server against an allowlist of type, length, format, and range, and reject the request instead of coercing the value.
- Validate after decoding, and validate again where the value crosses a trust boundary.
- Keep validation as a secondary control for injection. The primary control stays parameter binding and contextual encoding, as in the category `## Principles`.
