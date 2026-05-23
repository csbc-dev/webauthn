# Examples conventions

Rules every example under `examples/` follows. Keep new work compliant; if a
rule must change, change it here first.

## 1. Scope — target frameworks

Exactly four front-end demos of `<passkey-auth>`, each binding the element a
different way (and nothing else — keep the set focused):

| Example | Binding |
|---|---|
| `vanilla` | [`@wc-bindable/core`](https://www.npmjs.com/package/@wc-bindable/core) `bind()` |
| `react` | [`@wc-bindable/react`](https://www.npmjs.com/package/@wc-bindable/react) `useWcBindable` |
| `vue` | [`@wc-bindable/vue`](https://www.npmjs.com/package/@wc-bindable/vue) `useWcBindable` |
| `wcstack-state` | [`@wcstack/state`](https://www.npmjs.com/package/@wcstack/state) declarative `data-wcs` |

Use the **off-the-shelf adapter** for each framework — no hand-written binding glue.

## 2. Architecture — two servers, fixed

| Server | Port(s) | Role |
|---|---|---|
| `rp-server/` | 8787 | The **RP**: `WebAuthnCore` + `SimpleWebAuthnVerifier` + the two Fetch handlers. The *only* place WebAuthn decisions and verification happen. Shared by all. |
| `server/` | 5173 / 5174 / 5175 / 3100 | **One** static delivery server (a single process, one listener per front-end). Serves each front-end's static output. |

- The browser calls the RP **directly, cross-origin + CORS**. Each page's
  `challenge-url` / `verify-url` are **absolute** (they point at `:8787`).
- Session rides in an **`x-session-id` header** shim (demo-only).
- **No front-end embeds RP logic, and nothing proxies `/api`.** A front-end is
  pure delivery; the RP is the only backend.

## 3. Compile, then serve statically

- `vanilla` / `react` / `vue` are **Vite projects**: `npm run build` (`vite build`)
  → `dist/`. The shared `server/` serves that `dist/`.
- **Do not serve via the Vite dev server** for the canonical run. `npm run dev`
  exists only for hot-reload during development (it hits the same RP via CORS).
- `server/` is dependency-free (Node built-ins only). Register a new front-end by
  adding its port + `dist` dir to [`server/server.js`](./server/server.js).

## 4. `wcstack-state` specifics

- **Single self-contained file** — one `index.html`, no build, **no server-side
  injection**. The shared `server/` serves it verbatim (plus `/vendor/webauthn/`,
  see below). Everything (markup, inline state, bound elements, config) lives in
  that one file.
- **CDN-based**:
  - `@wcstack/state` → `https://esm.run/@wcstack/state/auto` (the CDN always
    serves the latest spec).
  - `@csbc-dev/webauthn` → `https://esm.run/@csbc-dev/webauthn/auto` **once it is
    published to npm**. Until then, the shared `server/` serves the local build at
    `/vendor/webauthn/auto.js` and `index.html` references that — swap the script
    `src` to the CDN URL after publishing.
- **`wcs-state` defined inline** via `<script type="module">export default {…}</script>`.
- **Track the latest `@wcstack/state` spec** (currently `1.10.x`): `data-wcs`
  directives, command tokens (`$commandTokens` + `command.start: $command.X`),
  and wc-bindable property/input binding. Loading `/auto` from the CDN keeps the
  runtime current; keep the `data-wcs` usage in `index.html` in sync when the
  spec changes.

## 5. Ports & origins

Ports are **fixed** (`5173`/`5174`/`5175`/`3100`). Each is the page's WebAuthn
origin, so it MUST be in the RP's `ALLOWED_ORIGINS` (or `EXTRA_ORIGINS`) in
[`rp-server/server.js`](./rp-server/server.js). Changing a port means changing it
in both the delivery server and the RP allow-list.

## 6. Demo-only shortcuts (never ship)

These keep the demos small; production must replace them:

- `x-session-id` header instead of an httpOnly `SameSite` cookie + CSRF token.
- `InMemoryChallengeStore` / `InMemoryCredentialStore` (lost on restart).
- `normalizeRegistrationUser` trusts the client's user.
- `resolveAuthenticationUserId` honors the client's userId (enumeration vector).

## 7. Adding a new framework example

1. **Vite framework**: create the project; use its `@wc-bindable/*` adapter;
   absolute RP URLs + the `x-session-id` shim; `vite build`; register the port +
   `dist` dir in `server/server.js`; add the origin to the RP allow-list.
2. **Declarative (wcstack-style)**: a single self-contained CDN file with inline
   state, served by `server/`.

## Layout

```
examples/
  rp-server/      RP server (8787)                — challenge / verify / store
  server/         static delivery (5173/5174/5175/3100)
  vanilla/        Vite + @wc-bindable/core        → dist/
  react/          Vite + @wc-bindable/react       → dist/
  vue/            Vite + @wc-bindable/vue         → dist/
  wcstack-state/  single CDN file + @wcstack/state (no build)
```

See [README.md](./README.md) for run instructions.
