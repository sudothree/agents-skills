# A04:2025 Cryptographic Failures

Source: [OWASP Top 10:2025 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/#list-of-mapped-cwes) on this page.

## Overview

Cryptographic failures include absent or weak cryptography, key leakage, and related errors. The OWASP page calls out unencrypted traffic and storage, old or weak algorithms and protocols, default or reused keys, keys checked into source, missing certificate and trust-chain validation, reused or ignored IVs, insecure modes such as ECB, unauthenticated encryption where authenticated encryption is needed, passwords used as keys without a KDF, weak randomness or predictable seeds, deprecated MD5 or SHA1, side channels, and downgrade paths.

The page's prevention guidance:

- Classify and label data; store sensitive keys in a hardware or cloud-based HSM.
- Use trusted implementations and encrypt data at rest and in transit.
- Use TLS 1.2 or later with forward secrecy and HSTS; avoid CBC and plan for post-quantum cryptography.
- Do not cache sensitive responses; discard sensitive data when no longer needed.
- Use adaptive salted password hashing such as Argon2, yescrypt, scrypt, or PBKDF2-HMAC-SHA-512.
- Use a CSPRNG for random values and never reuse a nonce or IV for a key.
- Use authenticated encryption and avoid deprecated hashes, modes, and padding.

An attacker can downgrade a connection to HTTP or weak TLS and steal a session cookie, or crack unsalted fast password hashes after a database leak.

## What fails

Sensitive data is left unencrypted, encrypted weakly or with bad key handling, or protected in transit with outdated protocols. Common causes: MD5 or SHA1 for passwords, static IVs or nonces, AES-CBC without authentication, predictable random values, keys in code, weak TLS settings, and retaining data that should not be stored.

## When to apply

- Hashing or verifying passwords, tokens, or API keys.
- Encrypting data at rest or signing payloads.
- Configuring TLS clients or servers, certificate checks, or cookie flags.
- Generating random identifiers, nonces, or reset tokens.
- Storing secrets, PII, payment data, or credentials.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Weak password hashing (fast or unsalted hash) | [CWE-916](classifications/cwe-916.md) | - | 11.4.2 | Page cites V11. |
| Broken or risky cryptographic algorithm or mode | [CWE-327](classifications/cwe-327.md) | - | 11.3.2 | Page cites V11. |
| Weak or reversible one-way hash | [CWE-328](classifications/cwe-328.md) | - | 11.4.1 | Page cites V11; OWASP list labels CWE-328 as Reversible One-Way Hash, MITRE canonical title is Use of Weak Hash. |
| Predictable random values for tokens or keys | [CWE-338](classifications/cwe-338.md) | - | 11.5.1 | Page cites V11. |
| Reused nonce or IV for a key | [CWE-323](classifications/cwe-323.md) | - | 11.3.4 | Page cites V11. |
| Hardcoded cryptographic key or secret | [CWE-321](classifications/cwe-321.md) | - | 13.3.1 | Page cites V11/V12/V14; secret handling requirement is V13.3.1. |
| TLS certificate chain not validated | [CWE-296](classifications/cwe-296.md) | - | 12.3.2 | Page cites V12. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Classify data first and mark what counts as sensitive under law, regulation, or business need.
- Do not retain sensitive data you do not need. Discard, tokenize, or truncate it.
- Use trusted, well-reviewed cryptographic implementations. Do not write custom crypto.
- Hash passwords with an adaptive salted hash and parameters reviewed for current hardware.
- Use authenticated encryption with a random nonce from a CSPRNG. Never reuse a nonce under the same key.
- Generate tokens, nonces, keys, and unguessable identifiers with a CSPRNG.
- Avoid MD5, SHA1, ECB, and CBC with PKCS#1 v1.5 padding for new designs.
- Encrypt sensitive data at rest, use TLS 1.2 or later, and keep certificate verification on.
- Store sensitive keys in an HSM or managed key service, with rotation.
- Compare secrets, MACs, and authentication tags in constant time.

## Rules

### Weak password hashing (fast or unsalted hash)

- Hash passwords with an adaptive salted hash: Argon2id, scrypt, yescrypt, or PBKDF2-HMAC-SHA-512 with parameters reviewed for current hardware.
- Never store passwords with a fast hash, a bare SHA-256, or a shared static salt.

### Broken or risky cryptographic algorithm or mode

- Avoid MD5, SHA1, ECB, and CBC with PKCS#1 v1.5 padding for new designs.
- Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305.

### Weak or reversible one-way hash

- Do not use a fast one-way hash for password storage.
- Use a password-specific KDF with a per-password salt.

### Predictable random values for tokens or keys

- Generate random values with a CSPRNG, never a general-purpose random generator or a predictable seed.
- Check the error from the random source before using the value.

### Reused nonce or IV for a key

- Generate a fresh random nonce for every encryption under a key.
- Reject a reused nonce or IV instead of continuing.

### Hardcoded cryptographic key or secret

- Store sensitive keys in an HSM or managed key service, with rotation.
- Keep keys, private keys, and connection strings with secrets out of code, config, env examples, and logs.

### TLS certificate chain not validated

- Set the TLS minimum version to 1.2 or later and leave certificate verification on.
- Never disable certificate verification for internal or external services.

### Category-wide controls

- Classify data and mark what counts as sensitive.
- Do not retain sensitive data you do not need. Disable caching of sensitive responses.
- Use trusted, well-reviewed cryptographic implementations. Do not write custom crypto.
- Compare secrets, MACs, and authentication tags in constant time.
- Plan migration for post-quantum algorithms where the data requires long confidentiality.

## During coding checklist

- [ ] Is the data actually sensitive, and does the design need to retain it?
- [ ] Is password material hashed with an adaptive algorithm and unique salt?
- [ ] Are encryption keys external to code and rotated through a defined path?
- [ ] Is every cipher AEAD with a unique random nonce?
- [ ] Are random tokens drawn from a CSPRNG?
- [ ] Are TLS minimum versions and certificate checks left on?

## Language notes

### Go

- Use `golang.org/x/crypto/argon2` or `bcrypt` for passwords, not `crypto/sha256` alone.
- Use `crypto/rand` for tokens, nonces, and keys, and check the returned error. Do not use `math/rand`.
- Use `cipher.NewGCM` with a fresh random nonce.
- Set `tls.Config.MinVersion` to TLS 1.2 or later and never set `InsecureSkipVerify`.
- Compare secrets with `subtle.ConstantTimeCompare` or `hmac.Equal`.

### Python

- Use `argon2-cffi` or `bcrypt` for passwords.
- Use `secrets` for tokens and nonces, not `random`.
- Use `cryptography` AESGCM or ChaCha20Poly1305 with a fresh nonce.
- Use an `ssl` context with `CERT_REQUIRED`. Do not pass `verify=False`.
- Compare secrets with `hmac.compare_digest`.

### PHP

- Use `password_hash($password, PASSWORD_ARGON2ID)` and `password_verify`.
- Use `random_bytes` or `random_int` for tokens and nonces.
- Use `sodium_crypto_aead_xchacha20poly1305_ietf_encrypt` and the matching decrypt function with a fresh nonce.
- Use `hash_equals` for secret comparison.
- Do not use `md5`, `sha1`, `rand`, or `mt_rand` for security values.

### JavaScript

- Node.js and Next.js use Argon2id for password hashing, `crypto.randomBytes` or `randomUUID` for tokens, and AES-GCM with a random nonce.
- React uses `crypto.getRandomValues` for browser tokens, never `Math.random`; keep API keys and encryption secrets out of client bundles.
- Verify TLS certificates by default; never disable `rejectUnauthorized` or set `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- Read keys from the environment or a secret store, not hardcoded constants or committed `.env` files.

## Go example

[A04 Go example](../../examples/go/a04-cryptographic-failures/a04-cryptographic-failures.md): a SHA-256 password hash and static IV, paired with salted Argon2id and AES-GCM with a random nonce.

## Python example

[A04 Python example](../../examples/python/a04-cryptographic-failures/a04-cryptographic-failures.md): an unsalted SHA-256 password hash and static-IV AES-CBC, paired with Argon2id, AES-GCM, and a random nonce from `secrets`.

## PHP examples

- [A04 Vanilla PHP example](../../examples/php/vanilla/a04-cryptographic-failures/a04-cryptographic-failures.md): an unsalted SHA-256 password hash and static-IV AES-CBC, paired with Argon2id via `password_hash` and XChaCha20-Poly1305 with a random nonce.
- [A04 Laravel example](../../examples/php/laravel/a04-cryptographic-failures/a04-cryptographic-failures.md): an unsalted SHA-256 password hash and static-IV AES-CBC, paired with Argon2id via `password_hash` and XChaCha20-Poly1305 with a random nonce.
- [A04 Symfony example](../../examples/php/symfony/a04-cryptographic-failures/a04-cryptographic-failures.md): an unsalted SHA-256 password hash and static-IV AES-CBC, paired with Argon2id via `password_hash` and XChaCha20-Poly1305 with a random nonce.

## JavaScript examples

- [A04 Node.js example](../../examples/javascript/node/a04-cryptographic-failures/a04-cryptographic-failures.md): SHA-256 password hashes and a static AES-CBC IV, paired with Argon2id and AES-GCM with a random nonce.
- [A04 Next.js example](../../examples/javascript/nextjs/a04-cryptographic-failures/a04-cryptographic-failures.md): weak hashing, a hardcoded key, and a skipped TLS check in Next.js, paired with Argon2id, env keys, and TLS verification.
- [A04 React example](../../examples/javascript/react/a04-cryptographic-failures/a04-cryptographic-failures.md): `Math.random` tokens and a hardcoded client key, paired with `crypto.getRandomValues` and server-held secrets.

## Audit checklist

### Weak password hashing (fast or unsalted hash)

- [ ] Does any password comparison or storage path use a fast hash?

### Broken or risky cryptographic algorithm or mode

- [ ] Are MD5, SHA1, or static IVs or nonces present?

### Weak or reversible one-way hash

- [ ] Is password storage free of MD5, SHA1, and bare SHA-256, and does each hash use a per-password salt?

### Predictable random values for tokens or keys

- [ ] Are tokens generated from a predictable seed, counter, or general-purpose random generator?

### Reused nonce or IV for a key

- [ ] Does every AEAD encryption use a fresh random nonce and reject a reused one?

### Hardcoded cryptographic key or secret

- [ ] Are secrets or private keys committed in code or env examples?

### TLS certificate chain not validated

- [ ] Does any TLS config disable verification or allow old versions?
- [ ] Do TLS clients and servers set a minimum version of TLS 1.2 and keep certificate verification on?

### Category-wide controls

- [ ] Is sensitive data stored beyond its retention need?
- [ ] Are secrets, MACs, and tags compared with a constant-time comparison instead of `==`?
- [ ] Does every unguessable token, nonce, or key come from a CSPRNG with checked errors?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `math/rand`, `crypto/rand`, `md5`, `sha1`, `sha256.Sum256`, `InsecureSkipVerify`, `tls.Config{`, `MinVersion`, `aes.NewCBC`, `cipher.NewGCM`, `subtle.ConstantTimeCompare` |
| Python | `hashlib.md5`, `hashlib.sha1`, `hashlib.sha256`, `random.`, `secrets.`, `AESGCM`, `Cipher`, `ssl.CERT_NONE`, `verify=False`, `hmac.compare_digest` |
| PHP | `md5(`, `sha1(`, `hash(`, `random_bytes`, `random_int`, `password_hash`, `sodium_crypto_aead`, `hash_equals`, `CURLOPT_SSL_VERIFYPEER` |

## Common mistakes

- Using a fast hash directly for passwords because it is fast.
- Generating a nonce with a general-purpose random generator, or reusing a constant nonce.
- Encrypting and then storing the key next to the data or in the repository.
- Setting the TLS minimum version to 1.0 to support an old client.
- Hashing tokens with a static salt shared across users.
- Logging decrypted payloads during debugging.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/#list-of-mapped-cwes), fetched 2026-12-22. 32 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-261 | Weak Encoding for Password | Variant | Weak password hashing (fast or unsalted hash) | 11.4.2 | [cwe-261](classifications/cwe-261.md) |
| CWE-296 | Improper Following of a Certificate's Chain of Trust | Rule group | TLS certificate chain not validated | 12.3.2 | [cwe-296](classifications/cwe-296.md) |
| CWE-319 | Cleartext Transmission of Sensitive Information | Coverage only | - | ASVS not mapped | [cwe-319](classifications/cwe-319.md) |
| CWE-320 | Key Management Errors (Prohibited) | Coverage only | - | ASVS not mapped | [cwe-320](classifications/cwe-320.md) |
| CWE-321 | Use of Hard-coded Cryptographic Key | Rule group | Hardcoded cryptographic key or secret | 13.3.1 | [cwe-321](classifications/cwe-321.md) |
| CWE-322 | Key Exchange without Entity Authentication | Coverage only | - | ASVS not mapped | [cwe-322](classifications/cwe-322.md) |
| CWE-323 | Reusing a Nonce, Key Pair in Encryption | Rule group | Reused nonce or IV for a key | 11.3.4 | [cwe-323](classifications/cwe-323.md) |
| CWE-324 | Use of a Key Past its Expiration Date | Coverage only | - | ASVS not mapped | [cwe-324](classifications/cwe-324.md) |
| CWE-325 | Missing Required Cryptographic Step | Coverage only | - | ASVS not mapped | [cwe-325](classifications/cwe-325.md) |
| CWE-326 | Inadequate Encryption Strength | Coverage only | - | ASVS not mapped | [cwe-326](classifications/cwe-326.md) |
| CWE-327 | Use of a Broken or Risky Cryptographic Algorithm | Rule group | Broken or risky cryptographic algorithm or mode | 11.3.2 | [cwe-327](classifications/cwe-327.md) |
| CWE-328 | Reversible One-Way Hash | Rule group | Weak or reversible one-way hash | 11.4.1 | [cwe-328](classifications/cwe-328.md) |
| CWE-329 | Not Using a Random IV with CBC Mode | Variant | Reused nonce or IV for a key | 11.3.4 | [cwe-329](classifications/cwe-329.md) |
| CWE-330 | Use of Insufficiently Random Values | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-330](classifications/cwe-330.md) |
| CWE-331 | Insufficient Entropy | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-331](classifications/cwe-331.md) |
| CWE-332 | Insufficient Entropy in PRNG | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-332](classifications/cwe-332.md) |
| CWE-334 | Small Space of Random Values | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-334](classifications/cwe-334.md) |
| CWE-335 | Incorrect Usage of Seeds in Pseudo-Random Number Generator(PRNG) | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-335](classifications/cwe-335.md) |
| CWE-336 | Same Seed in Pseudo-Random Number Generator (PRNG) | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-336](classifications/cwe-336.md) |
| CWE-337 | Predictable Seed in Pseudo-Random Number Generator (PRNG) | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-337](classifications/cwe-337.md) |
| CWE-338 | Use of Cryptographically Weak Pseudo-Random Number Generator(PRNG) | Rule group | Predictable random values for tokens or keys | 11.5.1 | [cwe-338](classifications/cwe-338.md) |
| CWE-340 | Generation of Predictable Numbers or Identifiers | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-340](classifications/cwe-340.md) |
| CWE-342 | Predictable Exact Value from Previous Values | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-342](classifications/cwe-342.md) |
| CWE-347 | Improper Verification of Cryptographic Signature | Coverage only | - | ASVS not mapped | [cwe-347](classifications/cwe-347.md) |
| CWE-523 | Unprotected Transport of Credentials | Coverage only | - | ASVS not mapped | [cwe-523](classifications/cwe-523.md) |
| CWE-757 | Selection of Less-Secure Algorithm During Negotiation('Algorithm Downgrade') | Variant | Broken or risky cryptographic algorithm or mode | 11.3.2 | [cwe-757](classifications/cwe-757.md) |
| CWE-759 | Use of a One-Way Hash without a Salt | Variant | Weak password hashing (fast or unsalted hash) | 11.4.2 | [cwe-759](classifications/cwe-759.md) |
| CWE-760 | Use of a One-Way Hash with a Predictable Salt | Variant | Weak password hashing (fast or unsalted hash) | 11.4.2 | [cwe-760](classifications/cwe-760.md) |
| CWE-780 | Use of RSA Algorithm without OAEP | Variant | Broken or risky cryptographic algorithm or mode | 11.3.2 | [cwe-780](classifications/cwe-780.md) |
| CWE-916 | Use of Password Hash With Insufficient Computational Effort | Rule group | Weak password hashing (fast or unsalted hash) | 11.4.2 | [cwe-916](classifications/cwe-916.md) |
| CWE-1240 | Use of a Cryptographic Primitive with a Risky Implementation | Variant | Broken or risky cryptographic algorithm or mode | 11.3.2 | [cwe-1240](classifications/cwe-1240.md) |
| CWE-1241 | Use of Predictable Algorithm in Random Number Generator | Variant | Predictable random values for tokens or keys | 11.5.1 | [cwe-1241](classifications/cwe-1241.md) |
