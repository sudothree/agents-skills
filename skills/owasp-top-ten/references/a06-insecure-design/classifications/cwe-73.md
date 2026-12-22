# CWE-73: External Control of File Name or Path

Source: [CWE-73](https://cwe.mitre.org/data/definitions/73.html)
Category: [A06:2025 Insecure Design](../a06-insecure-design.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

The design lets request data decide which file is read, written, or executed. A name, path, or prefix arrives from the caller and is joined to a base directory with no server-side mapping between the caller's choice and the object they are allowed to touch. The root cause is the design decision to expose a filesystem path as an input, not the string handling that follows.

## When to classify a finding here

- A download, preview, export, template, or import feature takes a file name or path from the request.
- The handler concatenates the value onto a directory and opens it without mapping the request to a stored record.
- The allowlist exists only in the client, or the server accepts any name that ends with an expected suffix.

## Evidence to cite

- The path construction and the open call, at `file:line`.
- The request field that supplies the name or path, and the base directory the design exposes.

## Fix

- Remove the path from the input contract. The client sends a record identifier and the server resolves the stored path from its own data.
- Confine every file operation to one configured base directory, resolve the final path, and reject anything that escapes it after resolution.
- Allowlist file types by content when the file is uploaded or generated, and keep executable or template files out of directories that the request path can reach.
