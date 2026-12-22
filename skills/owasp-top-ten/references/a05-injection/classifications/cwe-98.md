# CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')

Source: [CWE-98](https://cwe.mitre.org/data/definitions/98.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

A PHP `include` or `require` path is built from request input, so the attacker names a file the application did not intend. A stream wrapper such as `http://`, `data://`, or `php://input` can supply the included code when URL inclusion is allowed.

## When to classify a finding here

- `include`, `include_once`, `require`, or `require_once` receives a value that comes from the request.
- The include path is assembled from a base directory plus an input segment, and traversal or a wrapper name can change the result.

## Evidence to cite

- The include statement and the input path, at `file:line`.
- The `allow_url_include`, `allow_url_fopen`, and `open_basedir` settings where they matter.

## Fix

- Map request input to a fixed allowlist of include keys, and include absolute paths under a known directory.
- Never concatenate a path from input, and keep `allow_url_include` off.
