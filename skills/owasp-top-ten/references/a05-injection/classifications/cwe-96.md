# CWE-96: Improper Neutralization of Directives in Statically Saved Code ('Static Code Injection')

Source: [CWE-96](https://cwe.mitre.org/data/definitions/96.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

Input is written into code that is saved and executed later, such as a generated script, a template file on disk, or a configuration file that the runtime evaluates. The injected directive persists and runs on the next request, so a single write keeps executing after the request ends.

## When to classify a finding here

- A request writes a file that the application later includes, compiles, or serves as executable content.
- A generator writes request data into a stored template, plugin, schedule, or shell script.

## Evidence to cite

- The file write and the later include or execution, at `file:line`.
- The stored artifact path and the permissions that let it run.

## Fix

- Keep executable content out of reach of request input: store data files such as JSON or CSV instead of code.
- Generate from static templates, write outside the web root and any include path, and review any stored executable artifact as code.
