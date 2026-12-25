# A03 React Example: Software Supply Chain Failures

Reference: [A03 Software Supply Chain Failures](../../../../references/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md)

## Vulnerable

The Vite app declares React, the React DOM client, Vite, and the React plugin at `latest`, `.npmrc` disables the lock file, and CI installs fresh with an action that follows a branch.

```json
{
  "name": "storefront-web",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "preview": "vite preview"
  },
  "dependencies": {
    "react": "latest",
    "react-dom": "latest"
  },
  "devDependencies": {
    "@vitejs/plugin-react": "latest",
    "vite": "latest"
  }
}
```

```text
# .npmrc
package-lock=false
```

```js
// vite.config.js
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
});
```

```jsx
// src/main.jsx
import { createRoot } from 'react-dom/client';
import App from './App.jsx';

createRoot(document.getElementById('root')).render(<App />);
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

The browser bundle contains whatever React and Vite resolve to on build day, nobody reviews the version change, and the workflow can change through the action repository.

## Fixed

Exact versions, a committed lock file, `npm ci`, an audit gate, and pinned actions.

```json
{
  "name": "storefront-web",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "engines": {
    "node": "22.x"
  },
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "preview": "vite preview"
  },
  "dependencies": {
    "react": "19.1.0",
    "react-dom": "19.1.0"
  },
  "devDependencies": {
    "@vitejs/plugin-react": "4.4.1",
    "vite": "6.3.5"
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
  "name": "storefront-web",
  "version": "0.1.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "dependencies": {
        "react": "19.1.0",
        "react-dom": "19.1.0"
      },
      "devDependencies": {
        "@vitejs/plugin-react": "4.4.1",
        "vite": "6.3.5"
      }
    },
    "node_modules/vite": {
      "version": "6.3.5",
      "resolved": "https://registry.npmjs.org/vite/-/vite-6.3.5.tgz",
      "integrity": "sha512-<hash>"
    }
  }
}
```

```js
// vite.config.js
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
});
```

```jsx
// src/main.jsx
import { createRoot } from 'react-dom/client';
import App from './App.jsx';

createRoot(document.getElementById('root')).render(<App />);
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

Exact versions and the committed lock file make `npm ci` install the reviewed tree, fail when `package.json` and `package-lock.json` disagree, and reject a tarball whose integrity hash does not match. `npm audit --audit-level=high` fails the job when a dependency has a published advisory at high or critical severity. The workflow token is read-only and both actions are pinned to full commit SHAs. The browser cannot verify or patch its own bundle, so these controls stay in CI and the build; the server still enforces its own access and validation rules.

## Test idea

On the vulnerable tree, run `npm ci`. Expect exit code 1 with an error that `npm ci` can only install with an existing `package-lock.json`, because `.npmrc` disabled the lock file and no lock is committed. On the fixed tree, expect `npm ci`, `npm audit --audit-level=high`, and `npm run build` to exit 0, `npm ls react` to print `react@19.1.0`, and `npm ls vite` to print `vite@6.3.5`. Then set `react` to `latest` in the fixed tree's `package.json`, run `npm ci`, and expect exit code 1 with an error that `package.json` and `package-lock.json` are out of sync.
