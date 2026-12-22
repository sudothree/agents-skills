# CWE-76: Improper Neutralization of Equivalent Special Elements

Source: [CWE-76](https://cwe.mitre.org/data/definitions/76.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

The product neutralizes one form of a special element but not an equivalent form that the same parser accepts. A filter blocks `<script` but not a different case, an entity-encoded spelling, or an alternate delimiter, so the filter passes the value and the interpreter still recognizes the element.

## When to classify a finding here

- A blocklist or hand-written escaping routine handles a subset of the spellings the target parser accepts.
- A denylist is used where contextual encoding is required, and the review found an equivalent form that passes it.
- Input is checked before decoding, while the consumer parses it after decoding.

## Evidence to cite

- The filter or escaping routine, at `file:line`.
- The equivalent spelling that bypasses it, with the parser that accepts it.

## Fix

- Replace denylists and partial escaping with context-aware output encoding from a maintained library.
- Decode and normalize input before validating it, so the check compares the same form the interpreter will parse.
- Add a negative test for each equivalent spelling of the blocked element.
