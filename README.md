# @csbc-dev/webauthn

Declarative **WebAuthn / Passkeys** component for Web Components. Framework-agnostic passwordless authentication via `wc-bindable-protocol`.

```html
<!-- rpId / userVerification / attestation are server-authoritative and
     configured on WebAuthnCore — see "Server setup" and the
     "Server-authoritative fields" note below. They are intentionally
     NOT attributes on <passkey-auth>. -->
<passkey-auth
  id="passkey"
  mode="register"
  user-id="user-42"
  user-name="alice@example.com"
  user-display-name="Alice"
  challenge-url="/api/webauthn/challenge"
  verify-url="/api/webauthn/verify"
  data-wcs="status: registrationStatus; error: registrationError">
</passkey-auth>
```

Flip `trigger` to run the ceremony; observe `status`, `credentialId`, `user`, `error` through any wc-bindable adapter (React / Vue / Svelte / Solid / Preact / Alpine / Angular / vanilla).

---

## Architecture (Case C: browser-anchored execution Shell)

The same CSBC architecture as `@wc-bindable/s3`. Blob bytes are replaced by credential material, but the shape is identical: the Core owns decisions, while the Shell owns the browser-anchored execution the server cannot delegate.

| Plane | Where | Responsibility |
|-------|-------|----------------|
| **Decision** | Server (`WebAuthnCore`) | Challenge issuance (per-request nonce, server-stored), attestation / assertion verification, credential persistence |
| **Execution** | Browser (`<passkey-auth>`) | `navigator.credentials.create()` / `.get()` — anchored to browser platform, requires a user gesture, speaks directly to the authenticator (Touch ID / Windows Hello / YubiKey) |
| **Observation** | wcBindable | `status`, `credentialId`, `user`, `error` — reactive in every framework |

```
  browser                              server
┌────────────────────┐  POST          ┌─────────────────────┐
│ <passkey-auth>    │ ───────────►   │ WebAuthnCore        │
│  Shell (execution) │  challenge     │  (decision)         │
│                    │ ◄───────────── │                     │
│  navigator.        │                │  IChallengeStore    │
│  credentials.      │                │  ICredentialStore   │
│  create()/.get()   │                │  IWebAuthnVerifier  │
│                    │  POST          │                     │
│  authenticator UI  │ ───────────►   │                     │
│                    │  verify        │                     │
│                    │ ◄───────────── │                     │
└────────────────────┘                └─────────────────────┘
```

Neither side can do the other's work:

- The **Core cannot** invoke the browser authenticator (the user-gesture requirement and the CTAP wire protocol are platform-anchored).
- The **Shell cannot** be trusted to generate or verify challenges (it would trivially accept its own attestations and the authenticator's signature would be worthless).

So the data plane lives in the browser and the control plane lives on the server — exactly as with S3 direct-upload.

---

## Status surface

```ts
type WebAuthnStatus =
  | "idle"
  | "challenging"   // Shell is fetching the challenge + option blob
  | "creating"      // browser is running navigator.credentials.create()
  | "asserting"     // browser is running navigator.credentials.get()
  | "verifying"     // server is verifying the attestation/assertion
  | "completed"
  | "error";         // failed, refused or cancelled; see "Errors" below
```

**Core vs. Shell status progression.** The Shell `<passkey-auth>` passes through the full sequence because it drives `navigator.credentials.*` itself. The server-side `WebAuthnCore` only sees the control plane: it emits `idle → challenging → verifying → completed | error` and **never** emits `creating` or `asserting` (those states describe work happening in the browser, which the Core cannot observe). Code bound directly to a Core instance (e.g. a remote-proxy debugging surface) should not assume `creating`/`asserting` will arrive.

---

## Server setup

> **SECURITY REQUIRED — CSRF defense is mandatory.** The shipped handlers do **not** perform CSRF token checks or `Origin` header validation. The Shell sends `credentials: "include"` (cookies flow automatically), which makes both endpoints cross-site-forgeable unless YOU enforce CSRF defense in front of — or inside — your `resolveSessionId` hook. Without it, any third-party page can force-authenticate a logged-in user against your endpoints. See [CSRF and Origin header verification](#csrf-and-origin-header-verification) below for the minimum required defenses before you ship this to production. The WebAuthn signature check inside the verifier is NOT a substitute — a forged request still makes your server issue and store a challenge, which is a DoS vector.

> **Always import from `@csbc-dev/webauthn/server` on Node.** The root entry (`@csbc-dev/webauthn`) re-exports the `<passkey-auth>` custom-element class, which extends `HTMLElement` and is evaluated at module-load time. In any Node-only runtime (server, Workers, build scripts, tests under `node:` environments) `HTMLElement` is undefined and the import fails immediately with `ReferenceError: HTMLElement is not defined`. The `/server` subpath exports the `WebAuthnCore`, stores, verifier adapter, `HttpError`, and `createWebAuthnHandlers` — none of those touch DOM globals, so they load cleanly under Node, Bun, Deno, and Cloudflare Workers. Browser code uses the root entry; Node code uses `/server`.

Install the optional peer dep for the reference verifier:

```sh
npm i @csbc-dev/webauthn @simplewebauthn/server
```

Wire up a core + the two Fetch-API handlers. Mount them on whatever HTTP framework you use — they speak the platform `Request` / `Response` so Node 20+, Bun, Deno, Cloudflare Workers, Hono, and Next.js route handlers all work.

```ts
import {
  WebAuthnCore,
  InMemoryChallengeStore,
  InMemoryCredentialStore,
  SimpleWebAuthnVerifier,
  createWebAuthnHandlers,
  HttpError,
} from "@csbc-dev/webauthn/server";

const core = new WebAuthnCore({
  rpId: "example.com",
  rpName: "Example Inc.",
  origin: "https://example.com",
  challengeStore: new InMemoryChallengeStore(),
  credentialStore: new InMemoryCredentialStore(),
  verifier: new SimpleWebAuthnVerifier(),
  userVerification: "required",
});

const handlers = createWebAuthnHandlers(core, {
  // A visitor who is not signed in yet needs a session id too: see "Sessions".
  resolveSessionId: (req) => getSessionIdFromCookie(req),
  resolveUser: (userId) => db.users.get(userId),
  // Decides whose account the passkey is added to. Registration is refused
  // (403) without this hook.
  normalizeRegistrationUser: (req, proposed) => {
    const session = getSession(req);
    // Throwing HttpError(401) (or any Error with `.status`) becomes a
    // 401 response — without this convention auth failures collapse
    // into 500 and pollute infra alerts. See "Hook errors" below.
    if (!session) throw new HttpError(401, "sign in to register a passkey");
    return { ...proposed, id: session.userId };  // never trust client-supplied user.id
  },
  // Surface the user's existing credentialIds so the browser refuses
  // re-enrollment of the same authenticator instead of producing a
  // fresh attestation the Core would later reject.
  listExistingCredentials: async (_req, userId) =>
    (await db.credentials.byUser(userId)).map(c => c.credentialId),
  // The passkey has been verified: sign the user in.
  onAuthenticated: async (_req, { userId }) => ({
    "set-cookie": await startSession(userId),
  }),
  // The answer only says "verify failed". This is where the reason goes.
  onError: (error, { endpoint, status }) => {
    logger[status >= 500 ? "error" : "info"]({ endpoint, status, error });
  },
});

// e.g. with Hono
app.post("/api/webauthn/challenge", (c) => handlers.challenge(c.req.raw));
app.post("/api/webauthn/verify",    (c) => handlers.verify(c.req.raw));
```

### Core options

| Option | Default | Notes |
|--------|---------|-------|
| `rpId` | required | The bare domain, without scheme, port or path |
| `rpName` | required | Shown by some authenticators |
| `origin` | required | One origin or an array of them, each exactly as the browser reports it: `https://example.com`, without a trailing slash. `android:apk-key-hash:…` is accepted for native apps |
| `challengeStore`, `credentialStore`, `verifier` | required | See [below](#swap-the-defaults-for-production) |
| `userVerification` | `"preferred"` | Only `"required"` makes verify refuse a response without user verification |
| `residentKey` | `"required"` | Sign-in is usernameless by default, and only a discoverable credential can be used for it. An authenticator that cannot store one then refuses the registration, instead of creating a passkey that never signs in. Choose `"preferred"` only if every sign-in names the user through `resolveAuthenticationUserId` |
| `attestation` | `"none"` | A preference, not a requirement: see [Attestation](#attestation) |
| `allowCrossOrigin` | `false` | Accept ceremonies that ran in an iframe of another origin |
| `timeout` | `60000` | How long the browser waits for the authenticator, in ms. Sent no longer than `challengeTtlMs` |
| `challengeTtlMs` | `300000` | How long an issued challenge can be answered. Give `InMemoryChallengeStore` the same value when you raise it: `new InMemoryChallengeStore(ms)` |
| `challengeBytes` | `32` | At least 16 |

The constructor throws for a value outside these, so that a misspelt `"Required"` or an origin with a trailing slash fails at start-up.

### Whose account a passkey is registered to

The challenge request carries a `user` from the page, and a page can be made to send anything. If it were believed, anybody could add their own passkey to somebody else's account and sign in as them. So `mode: "register"` is refused with 403 unless you supply `normalizeRegistrationUser`, and what that hook returns is what counts. Take the `id` from the session, as in the example above.

`user.id` becomes the WebAuthn *user handle*, which an authenticator may reveal without verifying the user. Use an opaque id of at most 64 bytes, [not an e-mail address or a user name](https://www.w3.org/TR/webauthn-3/#sctn-user-handle-privacy).

### Sessions

`resolveSessionId` binds a challenge to one browser. It is needed **before** the sign-in as well: a visitor on the login page has no account session yet, so give them an anonymous one (a random id in an `HttpOnly` cookie), or the challenge request is answered with 401.

The handlers verify the passkey and nothing more. **`completed` in the browser does not mean that your application has signed anybody in**; that happens in `onAuthenticated(request, { userId, credentialId, user })`. It runs after a verified sign-in, never after a registration, and before the answer is sent. Start the session there, under a new session id. Headers it returns are added to the answer, for frameworks without another way to set a cookie. If it throws, the sign-in fails.

One session can hold several challenges at a time, so two tabs, or a registration next to a sign-in, do not disturb each other.

### Hook errors → HTTP status

Any handler hook can short-circuit to a specific status code by throwing `HttpError(status, message)` or any Error with a numeric `.status` in `[400, 600)` (only 4xx / 5xx are honored — a thrown error cannot produce a 2xx/3xx response, preventing a compromised hook from masking auth failures as "ok"). Defaults are picked per failure phase so that infra alerts tuned on 5xx behave correctly:

| Endpoint | Failure source | Default status |
|----------|----------------|---------------:|
| `challenge` | `resolveSessionId` throws | 401 |
| `challenge` | `mode: "register"` without `normalizeRegistrationUser` | 403 |
| `challenge` | other hook / Core throws | 500 |
| `verify` | `resolveSessionId` throws | 401 |
| `verify` | the Core refuses the response | 400 |
| `verify` | a store fails, or the verifier cannot run | 500 |
| `verify` | `resolveUser` or `onAuthenticated` throws | 500 |
| `verify` | `resolveUser` finds no user for a sign-in | 400 |

The split inside `verify` matters: a refusal is client-caused (expired challenge, replay, wrong origin) and shouldn't page anyone, while a failing store, a missing `@simplewebauthn/server` or a failing hook is the server's doing and must surface as 5xx. Authentication / authorization failures inside any hook should throw `HttpError(401)` or `HttpError(403)` so they neither pollute 5xx alerts nor get mis-classified as 400 client errors.

Caller-supplied `.status` overrides every default. `.status` values that are not integers in `[400, 600)` are ignored (the default for that phase applies) — this prevents an attacker-controlled error from downgrading a 500 to a 200 or emitting a redirect on a failure path. `HttpError`'s constructor enforces the same range up-front: `new HttpError(200, "...")` (or any non-integer / out-of-range status) throws a `RangeError` at the construction site, surfacing the misuse inside the offending hook instead of as a misleading 500 to the client. A plain `Error` carrying an out-of-range `.status` is not rejected at throw time, but is silently coerced to the default of the table above when the handler maps it to a response.

A hook that returns something outside its contract answers 500 instead of being taken at its word: a `resolveSessionId` that returns a `Response` rather than throwing, a `resolveUser` without `id` / `name` / `displayName` strings.

**`onError(error, { endpoint, status, request })`** receives every exception behind an answer. The answer itself is deliberately vague, and nothing is written to the console, so without this hook a misconfiguration looks like a failed passkey. For a refused response `error.cause` holds the reason (the verifier's own message, "unknown credential …"). The promise it returns is not awaited, and its own failure is ignored.

**`resolveUser`** may return a whole database row: only `id`, `name` and `displayName` are sent to the browser. When it returns `null` or `undefined` for a sign-in, the account is taken to be gone, and the sign-in is refused like one with an unknown passkey. When it fails after a *registration*, the answer is 500 although the passkey has been stored; see [When the answer is lost](#when-the-answer-is-lost).

### Authenticate enumeration defense

The handler **ignores client-supplied `userId` by default** in `mode: "authenticate"`. Without this, an unauthenticated caller could POST `{ mode: "authenticate", userId: "alice@example.com" }` to the challenge endpoint and read back Alice's `allowCredentials` — leaking which userIds have passkeys, the credential ids, and transports (e.g. presence of a platform authenticator). The default falls through to the usernameless / discoverable-credential flow (`allowCredentials: []`).

Opt in to userId-targeted authentication via `resolveAuthenticationUserId` — typical for step-up flows where the userId must match the signed-in session:

```ts
resolveAuthenticationUserId: (req, requested) => {
  const me = requireSignedInUser(req).id;
  if (requested && requested !== me) throw new HttpError(403, "step-up requires the same user");
  return me;
},
```

Return `null` to keep the request usernameless even when the client sent an id; throw `HttpError(...)` to refuse with a specific status. Only `null` has that meaning. `undefined` or `""` answers 500, because `getSession(req)?.userId` of an expired session would otherwise turn a step-up into a sign-in that any passkey satisfies.

A usernameless sign-in accepts **any** passkey registered here, also that of another user than the one signed in. To gate an action of the current user, use the hook above.

### Timing side-channel note

`verifyAuthentication` has multiple early-return rejection paths (missing challenge slot, expired challenge, unknown credential, userId mismatch) that complete in microseconds, while the success path runs a full ECDSA/RSA verify that takes tens of milliseconds. This timing delta is observable over the network and can support credential-id / user enumeration against a well-instrumented attacker. The implementation does NOT equalize these paths with a dummy verify — doing so would add a per-request ECDSA verify (DoS amplifier) and a poorly-chosen dummy credential leaks its own distinguishing timing. Deployments that treat credential-id secrecy as a security boundary should sit the Core behind a rate-limiter that rejects the Nth failed verify per client IP. The wire error strings are deliberately collapsed to a single "credential not recognized for this session" message for every reason that depends on the credential: unknown, another user's, a signature that does not verify. That closes the message-content channel of sign-in even though the timing channel remains. Reasons decided before the credential is looked up (no active challenge, an expired one, a malformed id) have messages of their own; they say nothing about it.

### Duplicate-credential defense

Even with `listExistingCredentials` populating the browser's exclude list, the Core re-checks at verify time: a credential whose `credentialId` is already persisted is rejected (separate messages for "already registered to this user" vs "to a different user"). This prevents both duplicate-enrollment audit-log noise and silent ownership transfer. Two registrations at the same time both pass that check, so `ICredentialStore.put` must insert and never overwrite.

A registration cannot hide that a credential id is already taken: it has to fail, as [the specification asks](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential), and with `attestation: "none"` a forged response is enough to ask. Only somebody who already knows the id can do so, and only where your `normalizeRegistrationUser` lets them register.

### When the answer is lost

A registration is stored before it is answered. When the connection breaks at that point, `abort()` is called during `verifying`, the element is removed, or `resolveUser` fails, the element reports an error although the passkey works. The user will try again, and what they see depends on `listExistingCredentials`:

- With it, the browser refuses with `InvalidStateError`. Show that as "this device is already registered", not as a failure.
- Without it, most authenticators replace the passkey of the same `user.id`, and the server keeps a record of the old one that no authenticator can answer.

The opposite also happens: when verify refuses a registration, the passkey stays on the authenticator and is offered at the next sign-in. Browsers that have it can be told with [`PublicKeyCredential.signalUnknownCredential()`](https://www.w3.org/TR/webauthn-3/#sctn-signalUnknownCredential). Do not call it when the answer is missing, or says "already registered": the passkey is then in use.

Removing a passkey is up to your application, against your own table. The stores have no delete method because the Core never deletes.

### Attestation

`attestation` asks the browser for a statement about the authenticator; it does not enforce one. Synced passkeys answer `none` whatever was asked, and a page can send a self-made statement. The Core therefore accepts every format the verifier accepts, and stores none of it. An application that must know the authenticator model needs [its own verifier](#bring-your-own-verifier): it receives the preference as `params.attestation`, checks the statement against its trust anchors, and throws.

### CSRF and Origin header verification

The Fetch-API handlers shipped here **do not themselves perform CSRF token checks or `Origin` / `Sec-Fetch-Site` header validation** — those are intentionally the responsibility of your `resolveSessionId` hook (and whatever middleware runs in front of the handlers). Two reasons:

1. Session-cookie decoding is already happening inside `resolveSessionId`, and CSRF defense is a property of that cookie surface (double-submit cookie, `SameSite=Strict|Lax`, sync token compare). Layering another CSRF scheme at the handler would duplicate — and potentially contradict — whatever the rest of your app does.
2. The Shell sets `credentials: "include"` on its fetch so cookie auth flows automatically. That same property makes the endpoints cross-site-forgeable if your session cookie does not opt into `SameSite` or your framework does not validate an anti-CSRF token.

Minimum recommended defenses (enforce inside `resolveSessionId` or a preceding middleware):

- `SameSite=Strict` (or at least `Lax`) on the session cookie, plus `Secure` and `HttpOnly`.
- Reject requests whose `Origin` header is neither the configured `origin` (passed to `WebAuthnCore`) nor same-site to the endpoint — matching the WebAuthn verifier's own origin check, but at the HTTP boundary.
- For frameworks that issue CSRF tokens (Laravel / Rails / Django / Next.js Server Actions), require and validate the token in `resolveSessionId` before returning the sessionId. Throw `HttpError(403, "csrf")` on mismatch. The Shell sends the token of Laravel and Rails on its own, and any other through `requestHeaders`; see [Request headers and CSRF tokens](#request-headers-and-csrf-tokens).

The `challenge` endpoint's default status for `resolveSessionId` throws is 401, but you can throw `HttpError(403, ...)` from the hook to surface a specific CSRF-failure status. Every WebAuthn ceremony also has an intrinsic origin check inside the verifier: `expectedOrigin` passed to `WebAuthnCore` is matched against the assertion's `clientDataJSON.origin`, so even if a CSRF bypass smuggled a request through, the authenticator signature would fail to verify — but relying on that as the only defense means that every forged challenge request still stores a slot for `challengeTtlMs`, which is a DoS vector you want to close earlier. (A forged verify request cannot use up the challenge of a ceremony in progress: it would have to contain that challenge.)

### Swap the defaults for production

The in-memory stores are **single-process only** and lose state on restart. For any horizontally-scaled deployment, implement `IChallengeStore` against Redis/Memcached (challenges are short-lived) and `ICredentialStore` against your primary database (credentials are long-lived). Both interfaces are tiny, two methods and four, but each has a rule that a straightforward implementation misses:

- `IChallengeStore.take(key)` reads **and** deletes in one step: `GETDEL` in Redis, not `GET` followed by `DEL`. Two requests that both read a challenge are a replay. The key is opaque (`<session id>:<challenge>`), every challenge has its own, and abandoned ones are never overwritten, so give them an expiry of `challengeTtlMs`.
- `ICredentialStore.put(record)` inserts and fails when the `credentialId` exists: a unique constraint, not an upsert.
- `ICredentialStore.updateCounter(id, counter)` should compare and write in one step, `… SET counter = :c WHERE id = :id AND (:c = 0 OR counter < :c)`, and return `false` when no row matched. Two copies of a cloned authenticator can otherwise sign in at the same moment. Returning nothing is allowed and leaves only the Core's own comparison.

```ts
import type { IChallengeStore, ChallengeSlot } from "@csbc-dev/webauthn/server";

class RedisChallengeStore implements IChallengeStore {
  async put(key: string, slot: ChallengeSlot) {
    await redis.set(`webauthn:${key}`, JSON.stringify(slot), { PX: 5 * 60_000 }); // challengeTtlMs
  }
  async take(key: string): Promise<ChallengeSlot | null> {
    const slot = await redis.getDel(`webauthn:${key}`);
    return slot ? JSON.parse(slot) : null;
  }
}
```

A Core can serve every request of a server: the handlers use only what its methods return. Its reactive properties (`status`, `user`, `credentialId`, `error`) belong to whichever request wrote them last, so do not show them to users. A listener that throws ends the Node process, as with any `EventTarget` there; use `onError` for logging.

### Bring your own verifier

`SimpleWebAuthnVerifier` is an optional adapter. Any class that implements `IWebAuthnVerifier` works:

```ts
import type { IWebAuthnVerifier } from "@csbc-dev/webauthn/server";

class MyVerifier implements IWebAuthnVerifier {
  async verifyRegistration(params) { /* ... */ }
  async verifyAuthentication(params) { /* ... */ }
}
```

Throw to refuse a response; the client is told a fixed message and `onError` gets your error as `cause`. When the verifier itself cannot run (an unreachable KMS, say), throw an error with `status: 500` and `clientVisible: false`. `verifyAuthentication` must report `newCounter` as an integer, `0` for an authenticator that does not count.

This mirrors how `s3-uploader` accepts a pluggable `IS3Provider`.

### What is left to you

`SimpleWebAuthnVerifier` and the Core together follow the [verification procedures of WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/#sctn-rp-operations), except that

- `response.userHandle` is not compared. The user is the owner of the credential whose signature verified, as stored here; the handle could only repeat that.
- the backup flags (`BE`, `BS`) are not stored or checked.
- attestation is not judged, see [above](#attestation).

---

## Browser setup

Register the element (typically in your app entry). The **root entry is browser-only** — it pulls in the `<passkey-auth>` custom-element class, which extends `HTMLElement` and cannot be evaluated in Node. If you import this from a Node-only module (server boot, build script, isomorphic helper running under SSR) you will get `ReferenceError: HTMLElement is not defined` at module load. Server / Node code must use `@csbc-dev/webauthn/server` instead — see the boundary note in [Server setup](#server-setup).

```ts
import { bootstrapWebAuthn } from "@csbc-dev/webauthn";
bootstrapWebAuthn();  // defines <passkey-auth>
```

`bootstrapWebAuthn({ tagNames: { webauthn: "my-passkey" } })` picks another tag name. It has to be the first call; a class can have one tag only. Properties assigned to an element before it is defined are taken over when it is.

### Attributes

| Attribute | Required | Notes |
|-----------|----------|-------|
| `mode` | yes | `"register"` or `"authenticate"`. Anything else fails before the first request, rather than create a passkey on a login page |
| `challenge-url` | yes | POST endpoint backed by `handlers.challenge` |
| `verify-url` | yes | POST endpoint backed by `handlers.verify` |
| `user-id` | `register`: yes | Stable, opaque identifier for the credential owner. A proposal only: the server decides |
| `user-name` | `register`: yes | Typically email |
| `user-display-name` | `register`: yes | Human-readable display name |
| `timeout` | no | How long the browser waits for the authenticator, in ms (default `60000`). **Used only when the server's option blob has none, and `WebAuthnCore` always sends one**: set `timeout` there |
| `request-timeout` | no | How long each of the two requests may take, in ms (default `30000`) |

Every attribute has a property in camel case. Assigning `null` or `undefined` removes the attribute, so a binding whose value has not arrived yet does not register a user called "undefined". Attributes are read when they are needed: `mode` at the start, the URLs when the request is sent.

### Properties without an attribute

| Property | Notes |
|----------|-------|
| `requestHeaders` | Extra headers for both requests: an object or a `Headers`, or a function `({ phase, mode, url }) => headers` called for each request. See [Request headers and CSRF tokens](#request-headers-and-csrf-tokens) |

`requestHeaders` has no attribute so that credentials do not end up in markup. It is declared in `wcBindable.inputs`, so a binding system can set it.

**Server-authoritative fields (intentionally not Shell attributes).** `rpId`, `userVerification`, and `attestation` are configured on the server-side `WebAuthnCore` (see [Server setup](#server-setup)) and returned to the browser inside the challenge option blob. There is deliberately no `rp-id` / `user-verification` / `attestation` attribute on `<passkey-auth>`: such a value belongs to the server, and an attribute would invite a page to weaken it. What protects you is the check at verify, not the missing attribute: a compromised page can call `navigator.credentials` itself. `userVerification: "required"` is checked there; `attestation` is [not](#attestation). The Shell consumes the server's values verbatim.

### Commands

- `element.start()` — run the ceremony (fetch challenge → call `navigator.credentials.*` → POST verify). Returns a `Promise<void>` that resolves on `completed` and rejects in every other case. Calling it again cancels the ceremony in progress: the earlier promise rejects with an `AbortError`, and only the last call runs.
- `element.abort()` — cancel the ceremony, also one that `start()` has only just been asked for. The browser's authenticator UI dismisses. During `verifying` it only stops waiting; see [When the answer is lost](#when-the-answer-is-lost).
- Setting `element.trigger = true` runs `start()` declaratively and resets the flag when that ceremony ends — use this from any wc-bindable binding system (`data-wcs="trigger: submitClicked"`, React `useWcBindable` input, etc.). Setting it to `false` cancels. The flag is back to `false` when `completed` or `error` is announced, so a listener can set it again.

Removing the element cancels the ceremony. Moving it within the document does not.

### Errors

`error` holds an `Error`, the same object `start()` rejects with. Tell them apart by `name`, and answers from the server by `status`:

| `error` | What happened |
|---------|---------------|
| `status` is a number, `phase` is `"challenge"` or `"verify"` | The server answered with that status. The message quotes the beginning of the body |
| `NotAllowedError` | The user dismissed the prompt, it timed out, or no passkey fits. Browsers do not say which |
| `InvalidStateError` | Registration: this authenticator already has a passkey of the user |
| `AbortError` | `abort()`, `trigger = false`, a newer `start()`, or the element was removed |
| `TimeoutError` | The server did not answer within `request-timeout` |
| `TypeError` | The request failed: offline, CORS, connection lost |

The state stays until the next `start()`. Passkey autofill (conditional mediation) is not supported.

---

## Wire format

**`POST challenge-url`** body
```json
{ "mode": "register", "user": { "id": "…", "name": "…", "displayName": "…" } }
```
or
```json
{ "mode": "authenticate", "userId": "…" }   // userId optional
```
Response is a `PublicKeyCredentialCreationOptionsJSON` or `PublicKeyCredentialRequestOptionsJSON` (base64url-encoded binary fields).

**`POST verify-url`** body
```json
{ "mode": "register" | "authenticate", "credential": { /* PublicKeyCredential serialized */ } }
```
Response: `{ "credentialId": "…", "user": { "id": "…", "name": "…", "displayName": "…" } | null }`.

Any other answer has a 4xx or 5xx status and the body `{ "error": "…" }`, a message for a log rather than for a user.

Both endpoints expect a session cookie / header the server-side `resolveSessionId` hook can decode; the Shell uses `credentials: "include"` on the fetch so cookies flow automatically, and adds the headers described below. Both requests refuse redirects.

### Request headers and CSRF tokens

Each request carries `content-type: application/json`, then:

1. **`requestHeaders`**, when set. An object or a `Headers` is copied when assigned; a `Map` or an array of pairs is refused. A function is called for each request with `{ phase: "challenge" | "verify", mode, url }`, so it can read a token that changes, and it must return the headers synchronously (a promise could outlive `abort()`). A value that is not a string, or a name or value that `fetch` would refuse, fails the ceremony before the request it was meant for, without quoting the value. (For `verify` that is after the user has confirmed, so let a function return the same kind of headers for both phases.) A `content-type` in it is replaced, since the body is JSON.

   ```js
   // Django: the csrftoken cookie as X-CSRFToken
   el.requestHeaders = () => {
     const token = document.cookie.match(/(?:^|; )csrftoken=([^;]*)/)?.[1];
     return token ? { "X-CSRFToken": token } : null;
   };
   // A bearer-token API
   el.requestHeaders = { Authorization: `Bearer ${token}` };
   ```

2. **A CSRF token**, for an endpoint of the page's own origin only, read again for every request. The `XSRF-TOKEN` cookie (Laravel), percent-decoded, is sent as `X-XSRF-TOKEN`; without it, `<meta name="csrf-token">` (Laravel, Rails) as `X-CSRF-TOKEN`. Only one of the two is sent: Laravel reads `X-CSRF-TOKEN` first, so a stale meta tag would defeat a fresh cookie. None is added when `requestHeaders` has either. In a sandboxed frame, whose origin is opaque, no token is looked up.

**Redirects are not followed.** A redirect would carry these headers to a URL that was not checked, and browsers drop only `Authorization` on a redirect to another origin. A redirected request fails the ceremony with `… request was redirected; redirects are not followed`; point `challenge-url` and `verify-url` at the endpoints themselves, with the exact path (a trailing-slash redirect counts).

---

## Why this component exists

Passkey adoption is being driven by every major SaaS right now. Integrating WebAuthn correctly requires the ceremony to straddle the browser and the server in a very specific way — and every framework's auth library reimplements that coordination from scratch.

With `passkey-auth`, the integration is declarative HTML plus two server handlers. The element exposes the same reactive surface through React, Vue, Svelte, Solid, Preact, Alpine, and Angular adapters because it speaks `wc-bindable-protocol` — the same 20-line protocol that backs every other CSBC component.

---

## Pairs naturally with `@wc-bindable/auth0`

Passkeys as a passwordless second factor fit cleanly inside an `<auth0-gate>` session: once the Auth0 flow completes, a `<passkey-auth mode="register">` ceremony attaches a platform authenticator to the user's Auth0 profile, and subsequent `<passkey-auth mode="authenticate">` gates high-value actions. For the latter, name the signed-in user through [`resolveAuthenticationUserId`](#authenticate-enumeration-defense), and let the server act on `onAuthenticated`, not the page on `completed`.

---

## License

MIT
