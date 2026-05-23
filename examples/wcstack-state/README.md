# passkey-auth × @wcstack/state

A demo in the style of wcstack's own [`state-auth0`](https://www.npmjs.com/package/@wcstack/state)
/ `state-ai` examples: one HTML page + one **dependency-free** Node server.
There is **no `package.json` and no `npm install`** for this folder.

[`@wcstack/state`](https://www.npmjs.com/package/@wcstack/state) reads
`<passkey-auth>`'s `wcBindable` schema and wires its inputs, reactive outputs,
and the `start()` command entirely through declarative `data-wcs` attributes —
no hand-written adapter.

Both components self-register via their `/auto` entry:

```html
<script type="module" src="/vendor/webauthn/auto.js"></script>          <!-- local build -->
<script type="module" src="https://esm.run/@wcstack/state/auto"></script> <!-- CDN -->
```

`@wcstack/state` loads from a CDN. `@csbc-dev/webauthn` isn't published yet, so
`server.mjs` serves its build under `/vendor/webauthn/` (swap that for
`https://esm.run/@csbc-dev/webauthn/auto` once it's on npm).

## How it fits together

`server.mjs` (Node built-ins only) serves the page + the local build, and
**proxies `POST /api/webauthn/*` to the shared backend** ([`../server`](../server)),
translating its httpOnly `sid` cookie into the `x-session-id` header that
backend expects. So the actual WebAuthn Core (challenge issuance, verification,
storage) runs in `../server`, exactly like `state-auth0`'s auth runs at Auth0.

## Run

```bash
# 1. from the repo root, once: build the package this serves
cd ../.. && npm install && npm run build && cd examples

# 2. start the shared backend (challenge/verify + verification)
cd server && npm install && npm start      # http://localhost:8787
```

```bash
# 3. in another terminal: start this demo (no install needed)
cd examples/wcstack-state
node server.mjs                            # http://localhost:3100
```

Open <http://localhost:3100>, register a passkey (Windows Hello / Touch ID / a
security key — `localhost` is a secure context), then sign in. Leave the sign-in
User ID blank for the usernameless / discoverable-credential flow.

`PORT` and `BACKEND` are configurable, e.g. `PORT=4000 BACKEND=http://localhost:9000 node server.mjs`.
If you change `PORT`, add `http://localhost:<port>` to the backend's allowed
origins (`ALLOWED_ORIGINS` / `EXTRA_ORIGINS` in `../server/server.mjs`).

## Demo shortcuts (not for production)

Same caveats as the shared backend: in-memory stores, a trusted
`normalizeRegistrationUser`, and a client-honored `resolveAuthenticationUserId`.
See [../server/server.mjs](../server/server.mjs).
