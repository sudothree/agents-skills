# A04 Next.js Example: Cryptographic Failures

Reference: [A04 Cryptographic Failures](../../../../references/a04-cryptographic-failures/a04-cryptographic-failures.md)

## Vulnerable

The registration server action stores a bare SHA-256 digest of the password, `next.config.mjs` publishes a key literal through `env`, the PII helper encrypts with one constant IV, the reset route builds a token from `Math.random` and a timestamp, and the upstream client turns TLS verification off.

```js
// next.config.mjs
const nextConfig = {
  env: {
    DATA_ENCRYPTION_KEY: '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0',
  },
};

export default nextConfig;
```

```js
// app/register/actions.js
'use server';

import { createHash } from 'node:crypto';
import { db } from '@/lib/db';

export async function register(formData) {
  const email = String(formData.get('email'));
  const password = String(formData.get('password'));
  const digest = createHash('sha256').update(password).digest('hex');
  await db.query('insert into users (email, password_hash) values ($1, $2)', [email, digest]);
  return { ok: true };
}
```

```jsx
// app/register/page.js
import { register } from './actions';

export default function RegisterPage() {
  return (
    <form action={register}>
      <input name="email" type="email" required />
      <input name="password" type="password" required />
      <button type="submit">Create account</button>
    </form>
  );
}
```

```js
// lib/pii.js
import 'server-only';
import { createCipheriv } from 'node:crypto';

const KEY = Buffer.from(process.env.DATA_ENCRYPTION_KEY, 'hex');
const IV = Buffer.from('0123456789abcdef', 'utf8');

export function encryptPii(plaintext) {
  const cipher = createCipheriv('aes-256-cbc', KEY, IV);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return body.toString('base64');
}
```

```js
// app/api/reset/route.js
import { db } from '@/lib/db';

export async function POST(request) {
  const { email } = await request.json();
  const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
  await db.query('update users set reset_token = $1 where email = $2', [token, email]);
  return Response.json({ ok: true });
}
```

```js
// lib/upstream.js
import 'server-only';
import https from 'node:https';

const agent = new https.Agent({ rejectUnauthorized: false });

export function fetchUpstream(path) {
  return new Promise((resolve, reject) => {
    https
      .get({ host: 'billing.internal.example', path, agent }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => resolve(body));
      })
      .on('error', reject);
  });
}
```

## Fixed

Same routes and pages, with Argon2id password hashing, a runtime environment key and no `env` block, AES-GCM with a fresh random nonce, `randomBytes` for the reset token, and TLS verification left on.

```js
// next.config.mjs
const nextConfig = {};

export default nextConfig;
```

```js
// lib/passwords.js
import 'server-only';
import argon2 from 'argon2';

export const HASH_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 4,
};

export function hashPassword(password) {
  return argon2.hash(password, HASH_OPTIONS);
}

export async function verifyPassword(stored, password) {
  if (!(await argon2.verify(stored, password))) {
    return { ok: false, needsRehash: false };
  }
  return { ok: true, needsRehash: argon2.needsRehash(stored, HASH_OPTIONS) };
}
```

```js
// app/register/actions.js
'use server';

import { db } from '@/lib/db';
import { hashPassword } from '@/lib/passwords';

export async function register(formData) {
  const email = String(formData.get('email'));
  const password = String(formData.get('password'));
  const hash = await hashPassword(password);
  await db.query('insert into users (email, password_hash) values ($1, $2)', [email, hash]);
  return { ok: true };
}
```

```js
// lib/pii.js
import 'server-only';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

function loadKey() {
  const raw = process.env.DATA_ENCRYPTION_KEY;
  if (!raw) throw new Error('DATA_ENCRYPTION_KEY is not set');
  const key = Buffer.from(raw, 'base64');
  if (key.length !== 32) throw new Error('DATA_ENCRYPTION_KEY must decode to 32 bytes');
  return key;
}

export function encryptPii(plaintext) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', loadKey(), nonce);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), body]).toString('base64');
}

export function decryptPii(blob) {
  const raw = Buffer.from(blob, 'base64');
  const nonce = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const body = raw.subarray(28);
  const decipher = createDecipheriv('aes-256-gcm', loadKey(), nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
}
```

```js
// app/api/reset/route.js
import { createHash, randomBytes } from 'node:crypto';
import { db } from '@/lib/db';
import { sendPasswordReset } from '@/lib/mailer';

export async function POST(request) {
  const { email } = await request.json();
  const token = randomBytes(32).toString('base64url');
  const tokenHash = createHash('sha256').update(token).digest('hex');
  await db.query(
    'update users set reset_token_hash = $1, reset_expires_at = now() + interval \'30 minutes\' where email = $2',
    [tokenHash, email],
  );
  await sendPasswordReset(email, token);
  return Response.json({ ok: true });
}
```

```js
// lib/upstream.js
import 'server-only';
import { readFile } from 'node:fs/promises';
import https from 'node:https';

let agentPromise;

function loadAgent() {
  agentPromise ??= readFile(process.env.UPSTREAM_CA_PATH, 'utf8').then(
    (ca) => new https.Agent({ ca, minVersion: 'TLSv1.2', rejectUnauthorized: true }),
  );
  return agentPromise;
}

export async function fetchUpstream(path) {
  const agent = await loadAgent();
  return new Promise((resolve, reject) => {
    https
      .get({ host: process.env.UPSTREAM_HOST, path, agent }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => resolve(body));
      })
      .on('error', reject);
  });
}
```

## Why it is fixed

Passwords now go through Argon2id, an adaptive salted hash whose work factor is stored with each digest, so identical passwords do not collide and a leaked table is expensive to test. The encryption key is read from the runtime environment that the deployment secret store injects, validated to 32 bytes before use, and no longer listed under `env` in `next.config.mjs`, so it does not reach the client bundle; the key literal that was committed must be rotated. PII is sealed with AES-256-GCM, which prefixes a fresh 12-byte nonce from the CSPRNG to every ciphertext and rejects tampering through the authentication tag, instead of CBC with one shared IV. The reset token is 32 bytes from `randomBytes` and only its SHA-256 digest and a 30 minute expiry are stored. The upstream client keeps certificate and hostname verification on, loads the private CA bundle from a path the deployment controls, and sets a TLS 1.2 minimum so an old protocol cannot be negotiated. The server component page and the form action signature are unchanged, so the browser flow stays the same.

## Test idea

POST the register form twice with `a@example.com` and `b@example.com` using the same password `correct horse` and query `select password_hash from users`: expect two different `$argon2id$` strings on the fixed tree and two equal 64-character hex strings on the vulnerable tree. Grep the fixed build with `grep -r '0f1e2d3c4b5a6978' .next/static` and expect no match. Call the PII encrypt path twice with `card 4111` and expect the two blobs to differ in their first 12 bytes and `decryptPii` to return the original text, then flip one byte of a blob and expect a thrown error and a 500 from the calling route. Call `POST /api/reset` with `{"email":"a@example.com"}` twice and expect two different 43-character tokens in the mailer, a 64-character hex digest in `reset_token_hash`, and a `reset_expires_at` about 30 minutes ahead. Start a local HTTPS server with a self-signed certificate, point `UPSTREAM_HOST` at it, and expect `fetchUpstream` to reject with `DEPTH_ZERO_SELF_SIGNED_CERT` on the fixed tree while the vulnerable agent returns the response body.
