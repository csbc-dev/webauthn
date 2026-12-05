# `@csbc-dev/webauthn` examples

Four front-end demos of the `<passkey-auth>` element. Each shows the same
reactive surface (`status` / `credentialId` / `user` / `error`) and the
`start()` command bound a different way:

> The rules these examples follow are written down in
> [CONVENTIONS.md](./CONVENTIONS.md) — read it before adding or changing one.

| Example | Port | Binding | Build |
|---|---|---|---|
| [`vanilla/`](./vanilla) | 5173 | [`@wc-bindable/core`](https://www.npmjs.com/package/@wc-bindable/core) `bind()` | `vite build` |
| [`react/`](./react) | 5174 | [`@wc-bindable/react`](https://www.npmjs.com/package/@wc-bindable/react) `useWcBindable` hook | `vite build` |
| [`vue/`](./vue) | 5175 | [`@wc-bindable/vue`](https://www.npmjs.com/package/@wc-bindable/vue) `useWcBindable` composable | `vite build` |
| [`wcstack-state/`](./wcstack-state) | 3100 | Declarative `data-wcs` via [`@wcstack/state`](https://www.npmjs.com/package/@wcstack/state) | none (plain HTML) |

Two servers run everything:

| Server | Port(s) | Role |
|---|---|---|
| [`rp-server/`](./rp-server) | 8787 | The **RP server** (shared): `WebAuthnCore` + `SimpleWebAuthnVerifier` + the two Fetch handlers |
| [`server/`](./server) | 5173 / 5174 / 5175 / 3100 | One **static delivery server** that serves every front-end (and injects `wcstack-state`'s config) |

The architecture matches wcstack's `state-auth0`: one **RP server**
([`rp-server/`](./rp-server)) does all the WebAuthn work (challenge / verify /
store), and a single static [`server/`](./server) delivers the front-ends. The
browser talks to the RP **directly** (cross-origin + CORS) — the same way
state-auth0's browser talks to the Auth0 cloud directly. No front-end embeds RP
logic, and nothing proxies `/api`.

- `vanilla` / `react` / `vue` build with Vite (`vite build`); [`server/`](./server)
  serves their `dist/`. They use an off-the-shelf
  [wc-bindable](https://github.com/wc-bindable-protocol/wc-bindable-protocol)
  adapter (no hand-written glue).
- `wcstack-state` needs no build: a plain HTML page (components loaded via
  `/auto`, CDN for `@wcstack/state`) that `server/` serves with config injection.
  See its [README](./wcstack-state/README.md).

This is CSBC **Case C**: every decision (challenge issuance/verification,
credential storage, user resolution) lives server-side in `WebAuthnCore`; the
browser `<passkey-auth>` Shell only carries the data plane that *must* run in
the browser — `navigator.credentials.create()/.get()`. The framework layer
holds no async ceremony logic at all.

## Prerequisites

- **Node ≥ 22** for the Vite examples: the `@wc-bindable` `^0.14.0` adapters they
  use declare it. The two servers run on Node ≥ 20.
- A platform authenticator works out of the box: **Windows Hello**, **Touch
  ID**, an Android phone, or a security key. `localhost` is a WebAuthn secure
  context, so no TLS cert is needed.

## 1. Build the package (once)

The examples depend on the local package via `file:../..` and import its
built output, so build `dist/` first from the repo root:

```bash
cd ..          # repo root: @csbc-dev/webauthn
npm install
npm run build
```

## 2. Start the RP server

```bash
cd examples/rp-server
npm install
npm start       # http://localhost:8787
```

Leave it running. It installs `@simplewebauthn/server@^11` (the version
`SimpleWebAuthnVerifier` is built against) for real signature verification.

## 3. Build the Vite front-ends

`wcstack-state` needs no build. For the other three:

```bash
cd examples/vanilla    # then react, then vue
npm install
npm run build          # produces dist/
```

## 4. Start the static delivery server

One process serves all four front-ends (on the ports in the table):

```bash
cd examples/server
npm start              # serves vanilla:5173 react:5174 vue:5175 wcstack-state:3100
```

Open any of the printed URLs, fill in the register form, and click **Create
passkey** — your authenticator prompts, the credential is verified and stored on
the RP. Then try **Sign in**; leave the login User ID blank to exercise the
usernameless / discoverable-credential flow.

> During development you can also run a single Vite example with `npm run dev`
> (hot reload) instead of building — it hits the same RP via CORS on its dev port.

> **Ports are fixed on purpose.** The browser stamps each request's WebAuthn
> origin with the page's origin, and the RP only accepts origins in its
> `ALLOWED_ORIGINS` list (`5173`/`5174`/`5175`/`3100`). A non-fixed port would
> silently break verification.
>
> **If a port is already in use**, change it for the delivery server
> (`VANILLA_PORT` / `REACT_PORT` / `VUE_PORT` / `WCSTACK_PORT` env) and add the
> new origin to the RP via `EXTRA_ORIGINS`:
>
> ```bash
> # terminal A:
> EXTRA_ORIGINS=http://localhost:6175 npm start            # in examples/rp-server
> # terminal B:
> VUE_PORT=6175 npm start                                   # in examples/server
> ```

## How requests reach the RP

Every front-end is a different origin from the RP (`:8787`), so the browser
calls the RP **directly, cross-origin**. The RP sets CORS headers
(`Access-Control-Allow-Origin` reflected for allowed origins, `…-Credentials: true`,
`…-Headers: content-type, x-session-id`) and answers the preflight. The Shell's
`challenge-url` / `verify-url` are absolute (they point at `:8787`), and a tiny
`x-session-id` shim travels with each request.

## Demo shortcuts (do NOT copy to production)

These keep the demo small; a real deployment must replace them:

- **Session id via an `x-session-id` header.** Each front-end wraps
  `window.fetch` to attach a random per-tab id. Real apps carry an httpOnly,
  `SameSite` session **cookie** and validate a **CSRF token** in
  `resolveSessionId`.
- **In-memory stores.** `InMemoryChallengeStore` / `InMemoryCredentialStore`
  are single-process and lose all state on restart. Use Redis/DB-backed
  implementations of `IChallengeStore` / `ICredentialStore` in production.
- **`normalizeRegistrationUser` trusts the client.** It records whatever user
  the form sent. Real apps pin the registering user to the signed-in account.
- **`resolveAuthenticationUserId` honors the client's userId.** Convenient for
  "log in as alice", but a user-enumeration vector — gate it behind a prior
  "username submitted" step in production.

## The adapters

The whole point of wc-bindable is that the framework glue is trivial and
already written for you:

- `@wc-bindable/core` — `bind(el, (name, value) => …)`, returns an unbind fn.
  Use it anywhere (vanilla, or inside any framework).
- `@wc-bindable/react` — `const [ref, values] = useWcBindable(initial)`.
- `@wc-bindable/vue` — `const { ref, values } = useWcBindable(initial)`.

`<passkey-auth>` exposes `status` / `credentialId` / `user` / `error` /
`trigger` as reactive properties and `start()` / `abort()` as commands, so the
same element drops into any of them unchanged.
