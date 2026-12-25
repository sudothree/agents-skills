# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

The image runs `next dev` with development dependencies, binds the Node inspector to every interface, and leaves browser source maps enabled in the configuration.

```dockerfile
FROM node:22
WORKDIR /app
ENV NODE_ENV=development NODE_OPTIONS=--inspect=0.0.0.0:9229
COPY . .
RUN npm install
EXPOSE 3000 9229
CMD ["npm", "run", "dev"]
```

```js
// next.config.mjs
const nextConfig = {
  productionBrowserSourceMaps: true,
};

export default nextConfig;
```

The artifact carries the development server and its tooling instead of a production build, and port 9229 lets anyone who reaches the container attach to the process and read environment values.

## Fixed

```dockerfile
FROM node:22-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NODE_ENV=production
RUN npm run build

FROM node:22-slim AS runner
WORKDIR /app
ENV NODE_ENV=production PORT=3000
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
COPY --from=build /app/public ./public
USER 10001
EXPOSE 3000
CMD ["node", "server.js"]
```

```js
// next.config.mjs
const nextConfig = {
  output: 'standalone',
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
};

export default nextConfig;
```

## Why it is fixed

The runtime image starts the standalone production server produced by `next build`, so `next dev`, the development overlay, and the dev dependencies are not in the shipped layer. The `--inspect` option is gone, so port 9229 has no listener, and only port 3000 is exposed. `productionBrowserSourceMaps: false` keeps source maps out of the browser build, `poweredByHeader: false` stops the `X-Powered-By` response header, `NODE_ENV=production` selects production behavior, and the process runs as a non-root user.

## Test idea

Build the fixed image and run it with `-p 3000:3000 -p 9229:9229`. Open a TCP connection to port 9229 and expect `ECONNREFUSED`. Run `docker exec app node -p "process.env.NODE_ENV"` and expect `production`. Send `GET /` and expect 200 with no `X-Powered-By` header. Run `docker image inspect app --format '{{json .Config.ExposedPorts}}'` and expect only `3000/tcp`.
