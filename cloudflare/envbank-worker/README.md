# EnvBank Cloudflare Worker

This package is the production sync runtime: one SQLite-backed Durable Object
per vault, fronted by Cloudflare Access. The hostname must require an Access
service token; EnvBank request signatures remain mandatory behind Access.

`wrangler.toml` contains only non-secret bindings. Deployments use Workers
versions and separate promotion; do not add plaintext secret files.

North American placement is requested through Smart Placement and account
configuration, but it is not a strict data-residency guarantee.

## Development

```sh
npm ci
npm run check   # TypeScript
npm test        # Node 24 or later; no Cloudflare account or network needed
```

The tests drive the Worker through its HTTP interface with signed requests.
`src/testing.ts` replaces Durable Object storage with an in-memory SQLite
database, so they do not cover Cloudflare Access, placement or storage limits.
