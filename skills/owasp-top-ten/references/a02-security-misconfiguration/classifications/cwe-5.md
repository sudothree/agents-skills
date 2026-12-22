# CWE-5: J2EE Misconfiguration: Data Transmission Without Encryption

Source: [CWE-5](https://cwe.mitre.org/data/definitions/5.html)
Category: [A02:2025 Security Misconfiguration](../a02-security-misconfiguration.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

A J2EE application or its deployment descriptor lets a component send data over plain HTTP or another unencrypted transport. Credentials, session identifiers, and personal data then travel in cleartext and can be read or altered on the network.

## When to classify a finding here

- A deployment descriptor sets the transport guarantee to `NONE` or omits `CONFIDENTIAL` for a component that handles credentials or personal data.
- The application listens on plain HTTP without a redirect, or a generated link uses an `http://` base URL.
- A client stub or service reference points at an unencrypted endpoint for a sensitive call.

## Evidence to cite

- The deployment descriptor element or connector setting, at `file:line`, and the value it carries.
- The request path that moves sensitive data, and the scheme it uses.

## Fix

- Require confidential transport in the descriptor and refuse a component that does not request it.
- Redirect plain HTTP to HTTPS and send HSTS on the HTTPS responses.
- Terminate TLS at a trusted proxy and drop requests that reach the app over plain HTTP, other than the redirect.
