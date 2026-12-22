# CWE-99: Improper Control of Resource Identifiers ('Resource Injection')

Source: [CWE-99](https://cwe.mitre.org/data/definitions/99.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

Input selects the identifier of a resource the code acts on, such as a file, a port, a connection, a user, or a database, so the attacker chooses which resource is read or written beyond the data the request should reach.

## When to classify a finding here

- Request input is used as a resource name or key rather than as a value in a query, for example a connection URL, a port, a log file name, or a table selected at runtime.
- An input value reaches a loader, driver, or client constructor that opens the named resource.

## Evidence to cite

- The identifier assignment and the input, at `file:line`.
- The call that opens or uses the named resource.

## Fix

- Map input to a fixed set of resources with an allowlist, and keep the identifier out of the attacker's control.
- Never build a resource URL, path, or name from input; select it from configuration or a table keyed by an allowed value.
