/**
 * Shared backend for every @csbc-dev/webauthn example.
 *
 * This is the CSBC "Core" half of the architecture: it owns every WebAuthn
 * *decision* — issuing/verifying challenges, persisting credentials,
 * resolving users — and exposes exactly two endpoints that the browser
 * `<passkey-auth>` Shell round-trips through:
 *
 *   POST /api/webauthn/challenge   -> server-issued challenge + option blob
 *   POST /api/webauthn/verify      -> verifies the attestation / assertion
 *
 * The same backend serves all four front-end demos (vanilla / react / vue /
 * wcstack), each running on its own Vite dev port. Requests reach here
 * through each Vite dev server's `/api` proxy, so the browser sees them as
 * same-origin.
 *
 * Run:  npm install && npm start   (listens on http://localhost:8787)
 */
import http from "node:http";
import {
  WebAuthnCore,
  InMemoryChallengeStore,
  InMemoryCredentialStore,
  SimpleWebAuthnVerifier,
  createWebAuthnHandlers,
} from "@csbc-dev/webauthn/server";

const PORT = Number(process.env.PORT ?? 8787);

// rpId is the registrable domain ONLY — no scheme, no port. "localhost" is
// treated as a secure context by browsers, so passkeys work over plain http
// during local development without a TLS cert.
const RP_ID = "localhost";

// The browser stamps `clientDataJSON.origin` with the *page* origin (the
// Vite dev-server port the demo is open on), and SimpleWebAuthnVerifier
// checks it. List every front-end origin the demos run on. If you change a
// Vite port (see each example's vite.config.js), add it here too.
const ALLOWED_ORIGINS = [
  "http://localhost:5173", // vanilla
  "http://localhost:5174", // react
  "http://localhost:5175", // vue
  "http://localhost:3100", // wcstack-state (static delivery server; browser calls this RP cross-origin)
  // Extra origins from the environment, comma-separated. Handy when a default
  // port is taken and you start a demo on another port:
  //   EXTRA_ORIGINS=http://localhost:6173 npm start
  ...(process.env.EXTRA_ORIGINS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
];

// ---------------------------------------------------------------------------
// Core (decision authority) + dev-only stores + real verifier
// ---------------------------------------------------------------------------
//
// NOTE: InMemory* stores are DEV-ONLY. The challenge store's consume-once
// take() is atomic only within this single process, and the credential store
// loses everything on restart. Production swaps these for Redis/DB-backed
// implementations of IChallengeStore / ICredentialStore.
const challengeStore = new InMemoryChallengeStore();
const credentialStore = new InMemoryCredentialStore();
const verifier = new SimpleWebAuthnVerifier(); // backed by @simplewebauthn/server@^11

const core = new WebAuthnCore({
  rpId: RP_ID,
  rpName: "passkey-auth examples",
  origin: ALLOWED_ORIGINS,
  challengeStore,
  credentialStore,
  verifier,
  userVerification: "preferred",
});

// Demo-only user directory. A real app stores users in its own database and
// pins the registering user to the authenticated session — it never trusts
// the client-supplied user blob verbatim (see normalizeRegistrationUser).
const users = new Map(); // userId -> { id, name, displayName }

const handlers = createWebAuthnHandlers(core, {
  // DEMO: the browser attaches a random per-tab id as the `x-session-id`
  // header (see each example's session shim). REAL apps derive this from an
  // httpOnly, SameSite session cookie and validate a CSRF token right here.
  resolveSessionId: (req) => req.headers.get("x-session-id"),

  // Map a verified credential's userId back to a display user for the Shell.
  resolveUser: (userId) =>
    users.get(userId) ?? { id: userId, name: userId, displayName: userId },

  // Registration: a real app overrides `proposed` with the signed-in
  // account. The demo trusts the client and just records who registered.
  normalizeRegistrationUser: (_req, proposed) => {
    users.set(proposed.id, proposed);
    return proposed;
  },

  // Registration: tell the browser which authenticators are already enrolled
  // for this user so it refuses to re-register the same device (better UX
  // than letting the Core reject the duplicate at verify time).
  listExistingCredentials: async (_req, userId) => {
    const records = await credentialStore.listByUser(userId);
    return records.map((r) => ({ id: r.credentialId, transports: r.transports }));
  },

  // Authentication: honor a requested userId for "log in as <user>"
  // (targeted) flows; return null to fall back to the usernameless /
  // discoverable-credential flow (allowCredentials: []). NOTE: honoring a
  // client-supplied id is a user-enumeration vector in production — gate it
  // behind a prior "username submitted" step. Fine for a local demo.
  resolveAuthenticationUserId: (_req, requestedUserId) => requestedUserId ?? null,

  // A verified sign-in. A REAL app starts its own session here, under a new
  // session id, and returns the cookie; the handlers sign nobody in.
  onAuthenticated: (_req, { userId }) => {
    console.log(`[backend] ${userId} signed in with a passkey`);
  },

  // Answers to the browser are deliberately vague ("verify failed"). The
  // reason is here, and `cause` says why a response was refused.
  onError: (error, { endpoint, status }) => {
    console.error(`[backend] ${endpoint} ${status}:`, error?.message, error?.cause ? `(${error.cause.message})` : "");
  },
});

// ---------------------------------------------------------------------------
// node:http <-> Fetch Request/Response bridge + permissive-but-scoped CORS
// ---------------------------------------------------------------------------

function applyCors(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    // Credentialed CORS cannot use "*" — reflect the specific origin.
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "content-type, x-session-id");
}

function toFetchHeaders(nodeHeaders) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(nodeHeaders)) {
    if (Array.isArray(v)) headers.set(k, v.join(", "));
    else if (v != null) headers.set(k, String(v));
  }
  return headers;
}

const server = http.createServer(async (req, res) => {
  applyCors(req, res);
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
  const route = url.pathname;

  if (
    req.method === "POST" &&
    (route === "/api/webauthn/challenge" || route === "/api/webauthn/verify")
  ) {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      const fetchReq = new Request(`http://localhost:${PORT}${route}`, {
        method: "POST",
        headers: toFetchHeaders(req.headers),
        body: body.length ? body : undefined,
      });
      const response = route.endsWith("/challenge")
        ? await handlers.challenge(fetchReq)
        : await handlers.verify(fetchReq);
      const text = await response.text();
      response.headers.forEach((value, key) => res.setHeader(key, value));
      res.writeHead(response.status);
      res.end(text);
    } catch (e) {
      // Unexpected — the handlers themselves never throw (they return JSON
      // Responses), so reaching here means a bridge bug, not a ceremony error.
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "internal", detail: String(e?.message ?? e) }));
    }
    return;
  }

  if (route === "/" || route === "/health") {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    res.end("passkey-auth examples backend is running.\n");
    return;
  }

  res.writeHead(404);
  res.end();
});

server.listen(PORT, () => {
  console.log(`[backend] listening on http://localhost:${PORT}`);
  console.log(`[backend] rpId="${RP_ID}"  origins=${ALLOWED_ORIGINS.join(", ")}`);
  console.log(`[backend] endpoints: POST /api/webauthn/challenge, POST /api/webauthn/verify`);
});
