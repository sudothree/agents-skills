# CWE-15: External Control of System or Configuration Setting

Source: [CWE-15](https://cwe.mitre.org/data/definitions/15.html)
Category: [A02:2025 Security Misconfiguration](../a02-security-misconfiguration.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

Request data reaches a setting that controls how the system or application behaves, such as a proxy target, base URL, log destination, language or template path, feature flag, or tenant selector. The caller can then change configuration the operator is supposed to own.

## When to classify a finding here

- A query parameter, header, cookie, or form field is assigned to a configuration key.
- Input selects an outbound host, a template or file path, a log level, or a security switch such as debug mode, TLS verification, or an authentication mode.
- A request value decides which environment, tenant, or backend the process uses.

## Evidence to cite

- The request source and the assignment to the setting, at `file:line`.
- The code that consumes the setting and the effect the caller gains.

## Fix

- Keep the setting in server-side configuration and let the caller choose only from a fixed, enumerated set of options.
- Reject unknown values with a generic error, and never let request data change a security control.
- Scope any caller-selected backend or tenant against the caller's authorization before use.
