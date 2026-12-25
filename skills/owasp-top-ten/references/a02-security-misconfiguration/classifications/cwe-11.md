# CWE-11: ASP.NET Misconfiguration: Creating Debug Binary

Source: [CWE-11](https://cwe.mitre.org/data/definitions/11.html)
Category: [A02:2025 Security Misconfiguration](../a02-security-misconfiguration.md)
ASVS: 13.4.2 (V13.4 Unintended Information Leakage)
Coverage: Variant of CWE-489

## What fails

An ASP.NET assembly is compiled or deployed as a debug binary. The `debug` attribute in `web.config` stays true, the Debug build configuration is published, or symbols ship with the site. The runtime then produces verbose error pages and keeps diagnostic behavior that only belongs in development.

## When to classify a finding here

- `<compilation debug="true">` is present in the production `web.config` and no release transform turns it off.
- The deployment contains Debug output, `.pdb` files, or `#if DEBUG` paths that expose internal detail.
- A custom error page is configured but a debug path still returns the exception detail.

## Evidence to cite

- The compilation element or build configuration that enables debug, at `file:line`.
- The deployed build output and symbol files, and the response that leaks exception detail.

## Fix

- Apply the [CWE-489](cwe-489.md) debug code fix.
- Set `debug="false"` in the release configuration and the release `web.config` transform, and publish with the Release build configuration.
- Enable custom errors so a failed request returns a generic body, and keep the detail in server-side logs.

## Examples

- [Go](../../../examples/go/a02-security-misconfiguration/classifications/cwe-11.md)
- [Python](../../../examples/python/a02-security-misconfiguration/classifications/cwe-11.md)
- [Vanilla PHP](../../../examples/php/vanilla/a02-security-misconfiguration/classifications/cwe-11.md)
- [Laravel](../../../examples/php/laravel/a02-security-misconfiguration/classifications/cwe-11.md)
- [Symfony](../../../examples/php/symfony/a02-security-misconfiguration/classifications/cwe-11.md)
- [Node.js](../../../examples/javascript/node/a02-security-misconfiguration/classifications/cwe-11.md)
- [Next.js](../../../examples/javascript/nextjs/a02-security-misconfiguration/classifications/cwe-11.md)

