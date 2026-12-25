# A03 Node.js Example: Software Supply Chain Failures

Reference: [A03 Software Supply Chain Failures](../../../../references/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md)

## Vulnerable

`express`, `pg`, and `pino` use the `latest` tag, `.npmrc` disables the lock file, and CI installs fresh with an action that follows a branch.

```json
{
  "name": "orders-api",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "start": "node src/server.js",
    "test": "node --test"
  },
  "dependencies": {
    "express": "latest",
    "pg": "latest",
    "pino": "latest"
  }
}
```

```text
# .npmrc
package-lock=false
```

```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: actions/setup-node@v4
      - run: npm install
      - run: npm test
```

Each build resolves a different release, nobody reviews the version change, and the workflow can change through the action repository.

## Fixed

Exact versions, a committed lock file, `npm ci`, an audit gate, a check that rejects floating specifiers, and pinned actions.

```json
{
  "name": "orders-api",
  "version": "1.0.0",
  "private": true,
  "engines": {
    "node": "22.x"
  },
  "scripts": {
    "start": "node src/server.js",
    "test": "node --test",
    "check:deps": "node scripts/check-lockfile.js"
  },
  "dependencies": {
    "express": "5.1.0",
    "pg": "8.16.3",
    "pino": "9.7.0"
  }
}
```

```text
# .npmrc
package-lock=true
save-exact=true
```

```json
{
  "name": "orders-api",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "dependencies": {
        "express": "5.1.0",
        "pg": "8.16.3",
        "pino": "9.7.0"
      }
    },
    "node_modules/express": {
      "version": "5.1.0",
      "resolved": "https://registry.npmjs.org/express/-/express-5.1.0.tgz",
      "integrity": "sha512-<hash>"
    }
  }
}
```

```js
// scripts/check-lockfile.js
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const floating = Object.entries(pkg.dependencies).filter(([, spec]) => !/^\d+\.\d+\.\d+$/.test(spec));

if (floating.length > 0) {
  console.error('non-exact dependency specifiers', floating);
  process.exit(1);
}
```

```yaml
# .github/workflows/ci.yml
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit-sha> # v4.2.2
      - uses: actions/setup-node@<commit-sha> # v4.2.0
        with:
          node-version: '22'
      - run: npm ci
      - run: npm audit --audit-level=high
      - run: npm run check:deps
      - run: npm test
```

## Why it is fixed

Exact versions and the committed lock file make `npm ci` install the reviewed tree, fail when `package.json` and `package-lock.json` disagree, and reject a tarball whose integrity hash does not match. `npm audit --audit-level=high` fails the job when a dependency has a published advisory at high or critical severity. `check:deps` rejects a floating specifier that is added back to `package.json`. The workflow has a read-only token and both actions are pinned to full commit SHAs, so a moved tag or branch cannot change what runs.

## Test idea

Set `express` to `latest` in the fixed tree's `package.json` and run `npm ci`. Expect exit code 1 with an error that `package.json` and `package-lock.json` are out of sync. Restore the file, change the `integrity` value for `express` in `package-lock.json` to a different hash, and run `npm ci`. Expect exit code 1 with an integrity mismatch error for `express`. Restore both files and expect `npm ci`, `npm audit --audit-level=high`, `npm run check:deps`, and `npm test` to exit 0 on Node.js 22.
