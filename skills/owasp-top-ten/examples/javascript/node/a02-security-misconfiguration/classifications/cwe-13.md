# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

The production database password is a plaintext value in a configuration file that is committed to the repository and copied into the image. The loader reads the file from the working directory with default permissions.

```json
{
  "database": {
    "host": "db",
    "name": "app",
    "user": "app",
    "password": "Pr0d-Passw0rd"
  }
}
```

```js
// src/config.js
import { readFileSync } from 'node:fs';

export function loadConfig(path = 'config/production.json') {
  return JSON.parse(readFileSync(path, 'utf8'));
}
```

## Fixed

The configuration file holds the path of the secret instead of the value. The loader reads the secret from the injected file, checks its mode, and rejects empty or default values.

```json
{
  "database": {
    "host": "db",
    "name": "app",
    "user": "app",
    "passwordFile": "/run/secrets/db_password"
  }
}
```

```js
// src/config.js
import { readFileSync, statSync } from 'node:fs';

const DEFAULT_PASSWORDS = new Set(['', 'changeme', 'postgres', 'password']);

export function loadConfig(path = '/etc/app/production.json') {
  const raw = JSON.parse(readFileSync(path, 'utf8'));
  const { passwordFile, ...database } = raw.database;

  const mode = statSync(passwordFile).mode;
  if ((mode & 0o077) !== 0) {
    throw new Error('database password file is readable by group or other');
  }

  const password = readFileSync(passwordFile, 'utf8').trim();
  if (DEFAULT_PASSWORDS.has(password)) {
    throw new Error('refusing empty or default database password');
  }

  return { ...raw, database: { ...database, password } };
}
```

## Why it is fixed

The repository file now stores a path, and the orchestrator mounts the password at `/run/secrets/db_password`, so the credential never enters the repository history, an image layer, or a configuration backup. The mode check rejects a secret file that group or other can read, which stops a deployment from leaving the secret at the default mode. The loader refuses an empty or common default value, so a copied sample cannot reach production. The configuration itself is read from `/etc/app` rather than the working directory, so a debug mount of the source tree does not supply it.

## Test idea

Run `grep -rn "Pr0d-Passw0rd" .` and expect no match. Start the server without the secret mounted and expect a non-zero exit with `ENOENT` for `/run/secrets/db_password` before it binds a port. Mount the secret with mode 0644 and expect `database password file is readable by group or other`. Mount it with mode 0400 and a strong value, start the server, and expect it to bind port 3000.
