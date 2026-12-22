# CWE-97: Improper Neutralization of Server-Side Includes (SSI) Within a Web Page

Source: [CWE-97](https://cwe.mitre.org/data/definitions/97.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

Input is placed in a page that the server processes for server-side includes, so an include directive in the input runs on the server instead of being served as text. The same failure applies to any template or page that the server re-parses before sending.

## When to classify a finding here

- Request input is written into a page or file served by a server with server-side includes enabled.
- A template or upload lands in a directory where the server parses directives in content.

## Evidence to cite

- The write site, at `file:line`.
- The server configuration that enables includes on that directory.

## Fix

- Disable server-side includes on any directory that holds user content.
- Never write request input into a server-parsed page, and encode the directive characters in content that the server will parse.
