# A03 Next.js Example: Software Supply Chain Failures

Reference: [A03 Software Supply Chain Failures](../../../../references/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md)

## Vulnerable

The storefront declares `next`, `react`, `react-dom`, and `pg` at `latest`, `.npmrc` disables the lock file, and CI installs fresh with an action that follows a branch.

```json
{
  "name": "storefront",
  "version": "0.1.0",
  "private": true,
  "scripts": {
    "dev": "next dev",
    "build": "next build",
    "start": "next start"
  },
  "dependencies": {
    "next": "latest",
    "react": "latest",
    "react-dom": "latest",
    "pg": "latest"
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
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: actions/setup-node@v4
      - run: npm install
      - run: npm run build
```

The Next.js runtime, React, and the database driver resolve to different releases on different build days, and the action repository can change without a commit in this project.

## Fixed

Exact versions, a committed lock file, `npm ci`, an audit gate, a standalone build from the locked tree, and pinned actions.

```json
{
  "name": "storefront",
  "version": "0.1.0",
  "private": true,
  "engines": {
    "node": "22.x"
  },
  "scripts": {
    "dev": "next dev",
    "build": "next build",
    "start": "next start"
  },
  "dependencies": {
    "next": "15.3.3",
    "react": "19.1.0",
    "react-dom": "19.1.0",
    "pg": "8.16.3"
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
  "name": "storefront",
  "version": "0.1.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "dependencies": {
        "next": "15.3.3",
        "react": "19.1.0",
        "react-dom": "19.1.0",
        "pg": "8.16.3"
      }
    },
    "node_modules/next": {
      "version": "15.3.3",
      "resolved": "https://registry.npmjs.org/next/-/next-15.3.3.tgz",
      "integrity": "sha512-<hash>"
    }
  }
}
```

```js
// next.config.mjs
const nextConfig = {
  output: 'standalone',
};

export default nextConfig;
```

```yaml
# .github/workflows/ci.yml
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit-sha> # v4.2.2
      - uses: actions/setup-node@<commit-sha> # v4.2.0
        with:
          node-version: '22'
      - run: npm ci
      - run: npm audit --audit-level=high
      - run: npm run build
```

## Why it is fixed

Exact versions and the committed lock file make `npm ci` install the reviewed tree, fail when `package.json` and `package-lock.json` disagree, and reject a tarball whose integrity hash does not match. `npm audit --audit-level=high` fails the job when a dependency has a published advisory at high or critical severity. `output: 'standalone'` makes the production server use the dependencies traced from the locked build instead of a full install resolved at deploy time. The workflow token is read-only and both actions are pinned to full commit SHAs, so a moved tag or branch cannot change what runs.

## Test idea

Set `react` to `latest` in the fixed tree's `package.json` and run `npm ci`. Expect exit code 1 with an error that `package.json` and `package-lock.json` are out of sync. Restore the file, change the `integrity` value for `next` in `package-lock.json`, and run `npm ci`. Expect exit code 1 with an integrity mismatch error for `next`. Restore both files and expect `npm ci`, `npm audit --audit-level=high`, and `npm run build` to exit 0, then run `npm ls next` and expect `next@15.3.3`.
