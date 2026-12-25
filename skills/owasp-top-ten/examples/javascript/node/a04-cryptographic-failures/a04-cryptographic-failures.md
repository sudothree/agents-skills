# A04 Node.js Example: Cryptographic Failures

Reference: [A04 Cryptographic Failures](../../../../references/a04-cryptographic-failures/a04-cryptographic-failures.md)

## Vulnerable

Passwords are hashed with an unsalted SHA-256 digest, profile records are encrypted with AES-256-CBC under a key literal and an all-zero IV, reset tokens come from `Math.random`, and the partner client turns certificate verification off. The deployment also sets `NODE_TLS_REJECT_UNAUTHORIZED=0`.

```js
// src/accounts.js
import crypto from 'node:crypto';
import express from 'express';

const AES_KEY = Buffer.from('9f2c1d7a4b6e8f0a1c3d5e7f9b2d4c6e', 'hex');
const STATIC_IV = Buffer.alloc(16, 0);

export function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

export function encryptProfile(record) {
  const cipher = crypto.createCipheriv('aes-256-cbc', AES_KEY, STATIC_IV);
  return Buffer.concat([cipher.update(record, 'utf8'), cipher.final()]).toString('base64');
}

const router = express.Router();

router.post('/accounts/:id/reset', (req, res) => {
  const token = Math.random().toString(36).slice(2, 10);
  res.json({ token });
});

export default router;
```

```js
// src/partner.js
import https from 'node:https';

export function sendPartnerEvent(payload) {
  const body = JSON.stringify(payload);
  const req = https.request(
    {
      host: 'partner.example.com',
      path: '/events',
      method: 'POST',
      rejectUnauthorized: false,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
    },
    (res) => res.resume(),
  );
  req.end(body);
}
```

Five failures sit in this code: a fast unsalted digest for passwords, a key literal committed with the source, a zero IV reused for every record, a token from a general-purpose generator, and a TLS client that accepts any certificate.

## Fixed

Passwords move to Argon2id with the parameters stored in the hash, the key comes from the environment at runtime, encryption uses AES-256-GCM with a fresh random nonce, the token is drawn from `crypto.randomBytes`, and the TLS client verifies the chain with a TLS 1.2 floor. `NODE_TLS_REJECT_UNAUTHORIZED` is no longer set.

```js
// src/keys.js
export function dataKey() {
  const key = Buffer.from(process.env.A04_DATA_KEY_B64 ?? '', 'base64');
  if (key.length !== 32) {
    throw new Error('A04_DATA_KEY_B64 must decode to 32 bytes');
  }
  return key;
}
```

```js
// src/accounts.js
import argon2 from 'argon2';
import crypto from 'node:crypto';
import express from 'express';
import pino from 'pino';
import { dataKey } from './keys.js';

const logger = pino({ redact: ['req.body.password', 'req.headers.authorization'] });
const HASH_OPTIONS = { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 4 };

export function hashPassword(password) {
  return argon2.hash(password, HASH_OPTIONS);
}

export async function verifyPassword(stored, password) {
  if (!(await argon2.verify(stored, password))) {
    return { ok: false, needsRehash: false };
  }
  return { ok: true, needsRehash: argon2.needsRehash(stored, HASH_OPTIONS) };
}

export function encryptProfile(record) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dataKey(), nonce);
  const ciphertext = Buffer.concat([cipher.update(record, 'utf8'), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]).toString('base64');
}

export function decryptProfile(payload) {
  const raw = Buffer.from(payload, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', dataKey(), raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
}

const router = express.Router();

router.post('/accounts/:id/reset', async (req, res) => {
  const token = crypto.randomBytes(32).toString('base64url');
  try {
    await req.db.query(
      "INSERT INTO password_resets (token, user_id, expires_at) VALUES ($1, $2, now() + interval '15 minutes')",
      [token, req.params.id],
    );
  } catch (err) {
    logger.error({ code: err.code }, 'reset_token_write_failed');
    return res.status(500).json({ error: 'reset_unavailable' });
  }
  res.status(202).json({ queued: true });
});

export default router;
```

```js
// src/partner.js
import https from 'node:https';
import pino from 'pino';

const logger = pino();
const agent = new https.Agent({ minVersion: 'TLSv1.2', rejectUnauthorized: true, keepAlive: true });

export function sendPartnerEvent(payload) {
  const body = JSON.stringify(payload);
  const req = https.request(
    {
      host: 'partner.example.com',
      path: '/events',
      method: 'POST',
      agent,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
    },
    (res) => res.resume(),
  );
  req.on('error', (err) => logger.warn({ code: err.code }, 'partner_event_failed'));
  req.end(body);
}
```

## Why it is fixed

Argon2id is an adaptive salted hash, so each password gets its own salt inside the returned `$argon2id$` string and offline guessing has to pay the 64 MiB memory cost per guess; `argon2.needsRehash` moves a legacy row forward while the plaintext is available at login. AES-256-GCM is an authenticated mode, so a tampered ciphertext or tag makes `decipher.final` throw instead of returning altered plaintext, and a fresh 12 byte nonce from the operating system generator is stored in front of the tag so no two records share a nonce under the key. The key is read from `A04_DATA_KEY_B64` at runtime, which keeps it out of the repository and lets the value rotate without a code change, and the length check fails closed when the variable is missing or wrong. A 256 bit token from `crypto.randomBytes` replaces the roughly 40 bit `Math.random` string. The `https.Agent` keeps chain and hostname verification on and refuses anything below TLS 1.2, so removing `NODE_TLS_REJECT_UNAUTHORIZED=0` leaves the client with no path that accepts an untrusted certificate. `pino` writes the error code only, so the token, password, and key material stay out of logs.

## Test idea

Hash `"correct horse battery staple"` twice and expect two different values that both start with `$argon2id$v=19$m=65536,t=3,p=4$`. Encrypt the same record twice, decode both values, and expect the first 12 bytes to differ; flip one byte of the tag and expect `decryptProfile` to throw and the caller to answer 500 with the log event `reset_token_write_failed`. Request `/accounts/7/reset` twice and expect two 202 responses whose tokens are 43 base64url characters and are not equal, and expect the table to hold no token from `Math.random`. Start the service with `A04_DATA_KEY_B64` unset and expect startup to throw `A04_DATA_KEY_B64 must decode to 32 bytes`. Point the partner client at a listener with a self-signed certificate and expect `partner_event_failed` with code `DEPTH_ZERO_SELF_SIGNED_CERT`, at a certificate issued for another host and expect `ERR_TLS_CERT_ALTNAME_INVALID`, and at a listener that offers only TLS 1.0 and expect the handshake to fail. Run `grep -rn "9f2c1d7a4b6e8f0a1c3d5e7f9b2d4c6e" src/` and expect no output.
