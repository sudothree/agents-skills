# CWE-16: Configuration

Source: [CWE-16](https://cwe.mitre.org/data/definitions/16.html)
Category: [A02:2025 Security Misconfiguration](../a02-security-misconfiguration.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

A component keeps a default, incomplete, or inconsistent configuration, so a control that should be on is off or set to a weak value. This is the category-level weakness: the specific failure can be default accounts, directory listing, unused sample apps, verbose errors, missing headers, or open cloud storage.

## When to classify a finding here

- A framework, server, database, or cloud resource runs with shipped defaults that weaken security.
- Environments differ in a way that changes security behavior, such as debug on in one and off in another.
- A hardening step is missing: no security headers, no directory listing control, no read and write timeouts, no storage permission review.
- Configuration is stale after an upgrade, so a security feature stays disabled.

## Evidence to cite

- The configuration file and setting with its insecure value, at `file:line`.
- The environment and deployment where the setting applies, and the default it departs from.
- The verification step that should catch the drift, or its absence.

## Fix

- Keep a versioned hardening baseline and apply it identically to every environment, with distinct credentials per environment.
- Remove unused features, components, samples, and documentation from the deployment.
- Send the security headers on every response and set explicit server timeouts.
- Centralize error responses and keep verbose detail server-side.
- Automate a configuration check that runs on every config change and at least annually.
