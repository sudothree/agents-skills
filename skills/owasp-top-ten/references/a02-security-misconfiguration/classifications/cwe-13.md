# CWE-13: ASP.NET Misconfiguration: Password in Configuration File

Source: [CWE-13](https://cwe.mitre.org/data/definitions/13.html)
Category: [A02:2025 Security Misconfiguration](../a02-security-misconfiguration.md)
ASVS: 13.3.1 (V13.3 Secret Management)
Coverage: Variant of CWE-260

## What fails

An ASP.NET `web.config` or `app.config` file stores a password or a connection string credential in cleartext. The file often sits under the site root, is copied into an image, or is readable by accounts that should not have the password.

## When to classify a finding here

- An `appSettings` or `connectionStrings` entry carries a real password or account key.
- A `machineKey` value, SMTP credential, or storage key is written in the config file.
- The same credential appears in a config transform or a sample config that ships with the site.

## Evidence to cite

- The configuration key with a redacted value, at `file:line`. Do not quote the secret.
- The deployment path and file permission that let another actor read it.

## Fix

- Apply the [CWE-260](cwe-260.md) configuration secret fix.
- Encrypt the section with protected configuration, or read the value from a managed identity or a secret store at runtime.
- Rotate the exposed credential, and keep the config file outside the web root with restrictive permissions.

## Examples

- [Go](../../../examples/go/a02-security-misconfiguration/classifications/cwe-13.md)
- [Python](../../../examples/python/a02-security-misconfiguration/classifications/cwe-13.md)
- [Vanilla PHP](../../../examples/php/vanilla/a02-security-misconfiguration/classifications/cwe-13.md)
- [Laravel](../../../examples/php/laravel/a02-security-misconfiguration/classifications/cwe-13.md)
- [Symfony](../../../examples/php/symfony/a02-security-misconfiguration/classifications/cwe-13.md)
- [Node.js](../../../examples/javascript/node/a02-security-misconfiguration/classifications/cwe-13.md)
- [Next.js](../../../examples/javascript/nextjs/a02-security-misconfiguration/classifications/cwe-13.md)

