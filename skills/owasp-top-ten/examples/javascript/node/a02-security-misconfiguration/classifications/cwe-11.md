# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

The image installs development dependencies, enables source maps, and starts the process with the inspector bound to every interface while `NODE_ENV` stays at `development`.

```dockerfile
FROM node:22
WORKDIR /app
ENV NODE_ENV=development NODE_OPTIONS=--enable-source-maps
COPY . .
RUN npm install
EXPOSE 3000 9229
CMD ["node", "--inspect=0.0.0.0:9229", "src/server.js"]
```

```js
// src/server.js
import pino from 'pino';

const logger = pino({ level: 'debug' });

logger.debug({ node: process.version }, 'server starting');
```

The shipped artifact keeps the debug tooling and test files, and port 9229 lets anyone who reaches the container attach to the process, read environment values, and evaluate code.

## Fixed

```dockerfile
FROM node:22-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:22-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY src ./src
USER 10001
EXPOSE 3000
CMD ["node", "src/server.js"]
```

## Why it is fixed

The runtime stage contains only the production dependency tree and `src`, so `nodemon`, the test runner, and the test files are absent. The `--inspect` flag and `--enable-source-maps` are gone, so no debug listener exists and stack traces do not map back to original source. Only port 3000 is exposed, the process runs as a non-root user, and `NODE_ENV=production` makes the application and its libraries use production defaults instead of development diagnostics.

## Test idea

Build the fixed image and run it with `-p 3000:3000 -p 9229:9229`. Open a TCP connection to port 9229 and expect `ECONNREFUSED`. Run `docker exec app node -p "process.env.NODE_ENV"` and expect `production`. Run `docker exec app node -e "try { require.resolve('nodemon'); console.log('present'); } catch { console.log('absent'); }"` and expect `absent`. Run `docker image inspect app --format '{{json .Config.ExposedPorts}}'` and expect only `3000/tcp`.
