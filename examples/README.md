# `@csbc-dev/webauthn` examples

Four front-end demos of the `<passkey-auth>` element. Each shows the same
reactive surface (`status` / `credentialId` / `user` / `error`) and the
`start()` command bound a different way:

| Example | Port | Binding | Setup |
|---|---|---|---|
| [`vanilla/`](./vanilla) | 5173 | [`@wc-bindable/core`](https://www.npmjs.com/package/@wc-bindable/core) `bind()` | Vite + shared `server/` |
| [`react/`](./react) | 5174 | [`@wc-bindable/react`](https://www.npmjs.com/package/@wc-bindable/react) `useWcBindable` hook | Vite + shared `server/` |
| [`vue/`](./vue) | 5175 | [`@wc-bindable/vue`](https://www.npmjs.com/package/@wc-bindable/vue) `useWcBindable` composable | Vite + shared `server/` |
| [`wcstack-state/`](./wcstack-state) | 3100 | Declarative `data-wcs` via [`@wcstack/state`](https://www.npmjs.com/package/@wcstack/state) | No bundler, **no `package.json`** — depless `server.mjs`, CDN + `/auto` |
| [`server/`](./server) | 8787 | Shared Core: `WebAuthnCore` + `SimpleWebAuthnVerifier` + the two Fetch handlers | — |

`vanilla` / `react` / `vue` are Vite apps that use an off-the-shelf
[wc-bindable](https://github.com/wc-bindable-protocol/wc-bindable-protocol)
adapter (no hand-written glue). `wcstack-state` is built like wcstack's own
`state-auth0` / `state-ai` examples — a plain HTML page + a dependency-free
`server.mjs`, components loaded via `/auto` (CDN for `@wcstack/state`). All four
front-ends use the shared `server/` backend.

This is CSBC **Case C**: every decision (challenge issuance/verification,
credential storage, user resolution) lives server-side in `WebAuthnCore`; the
browser `<passkey-auth>` Shell only carries the data plane that *must* run in
the browser — `navigator.credentials.create()/.get()`. The framework layer
holds no async ceremony logic at all.

## Prerequisites

- **Node ≥ 20**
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

## 2. Start the shared backend

```bash
cd examples/server
npm install
npm start       # http://localhost:8787
```

Leave it running. It installs `@simplewebauthn/server@^11` (the version
`SimpleWebAuthnVerifier` is built against) for real signature verification.

## 3. Start one (or more) Vite front-ends

In a second terminal:

```bash
cd examples/react      # or vanilla / vue
npm install
npm run dev            # opens on its fixed port (see table)
```

Open the printed URL, fill in the register form, and click **Create passkey** —
your authenticator prompts, the credential is verified and stored server-side.
Then try **Sign in**. Leave the login User ID blank to exercise the
usernameless / discoverable-credential flow.

### …or the `wcstack-state` demo

No `npm install` — just point it at the running shared backend:

```bash
cd examples/wcstack-state
node server.mjs        # http://localhost:3100
```

> **Ports are fixed on purpose** (`strictPort`). The browser stamps each
> request's WebAuthn origin with the page's origin (the Vite port), and the
> backend verifier only accepts origins in its `ALLOWED_ORIGINS` list
> (`5173`–`5176`). A non-fixed port would silently break verification, so a
> collision fails loudly instead.
>
> **If a default port is already in use**, change the example's `vite.config.js`
> port and tell the backend about the new origin via the `EXTRA_ORIGINS` env:
>
> ```bash
> # example: run the vue demo on 6175 instead of 5175
> #   vue/vite.config.js -> server.port: 6175
> EXTRA_ORIGINS=http://localhost:6175 npm start   # in examples/server
> ```

## How requests reach the backend

Each Vite dev server proxies `/api/*` to `http://localhost:8787`, so the
browser sees same-origin requests. That keeps the Shell's credentialed fetch
(`credentials: "include"`) and the WebAuthn origin check straightforward.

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
