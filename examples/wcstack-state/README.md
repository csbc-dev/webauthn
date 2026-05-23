# passkey-auth × @wcstack/state

A demo in the style of wcstack's own [`state-auth0`](https://www.npmjs.com/package/@wcstack/state)
/ `state-ai` examples: a single plain HTML page, no build step. It splits the
two concerns the same way state-auth0 does:

| Role | Here | state-auth0 analog |
|---|---|---|
| Auth/RP backend (challenge, verify, store) | the shared **[`../rp-server`](../rp-server)** | the **Auth0 cloud** |
| Page delivery + config injection | the shared **[`../server`](../server)** (static) | state-auth0's `server.js` |

[`@wcstack/state`](https://www.npmjs.com/package/@wcstack/state) reads
`<passkey-auth>`'s `wcBindable` schema and wires its inputs, reactive outputs,
and the `start()` command entirely through declarative `data-wcs` attributes —
no hand-written adapter. The browser talks to the RP server **directly**
(cross-origin + CORS) — exactly as state-auth0's browser talks to Auth0 directly.

Both components self-register via their `/auto` entry:

```html
<script type="module" src="/vendor/webauthn/auto.js"></script>            <!-- local build -->
<script type="module" src="https://esm.run/@wcstack/state/auto"></script> <!-- CDN -->
```

`@wcstack/state` loads from a CDN. `@csbc-dev/webauthn` isn't published yet, so
the delivery server serves its build under `/vendor/webauthn/` (swap that for
`https://esm.run/@csbc-dev/webauthn/auto` once it's on npm).

The delivery server injects the bound `<passkey-auth>` elements
(`__WEBAUTHN_ELEMENTS__`) with the RP server's absolute URL — same injection
technique as state-auth0's `__AUTH_ELEMENT__`. A small inline shim adds an
`x-session-id` header so the cross-origin RP can bind the session.

## Run

This demo is served by the shared [`../server`](../server) (no build, no own
deps). From the repo:

```bash
cd ../.. && npm install && npm run build           # build @csbc-dev/webauthn once
cd examples/rp-server && npm install && npm start  # RP server on :8787
# in another terminal:
cd examples/server && npm start                    # serves this on http://localhost:3100
```

Open <http://localhost:3100>, register a passkey (Windows Hello / Touch ID / a
security key — `localhost` is a secure context), then sign in. Leave the sign-in
User ID blank for the usernameless / discoverable-credential flow.

See the top-level [examples README](../README.md) for the full setup and how to
change ports.

## Demo shortcuts (not for production)

The session id rides in an `x-session-id` header (a real app uses an httpOnly
`SameSite` cookie + CSRF token). The RP's other shortcuts (in-memory stores,
trusted `normalizeRegistrationUser`, client-honored
`resolveAuthenticationUserId`) live in [../rp-server/server.js](../rp-server/server.js).
