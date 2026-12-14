import { describe, it, expect, beforeEach, vi } from "vitest";
import { WebAuthnCore } from "../src/core/WebAuthnCore";
import { InMemoryCredentialStore } from "../src/stores/InMemoryCredentialStore";
import {
  createWebAuthnHandlers as create, type CreateWebAuthnHandlersOptions,
} from "../src/server/createWebAuthnHandlers";
import { RecordingChallengeStore } from "./fixtures";
import { HttpError } from "../src/server/HttpError";
import { decode } from "../src/codec/base64url";
import {
  IWebAuthnVerifier, VerifiedRegistration, VerifiedAuthentication,
} from "../src/types";

function decodedUserId(encoded: string): string {
  return new TextDecoder().decode(decode(encoded));
}

class FakeVerifier implements IWebAuthnVerifier {
  nextReg: VerifiedRegistration = { credentialId: "cred-1", publicKey: "pk", counter: 0 };
  nextAuth: VerifiedAuthentication = { credentialId: "cred-1", newCounter: 1 };
  async verifyRegistration() { return this.nextReg; }
  async verifyAuthentication() { return this.nextAuth; }
}

/** Registration needs a hook that decides whose account it is. Most tests here
 *  are about something else and take the proposed user. */
function createWebAuthnHandlers(core: WebAuthnCore, options: CreateWebAuthnHandlersOptions) {
  return create(core, { normalizeRegistrationUser: (_req, proposed) => proposed, ...options });
}

// The challenge store of the running test; `issued.answer()` is client data
// for the last challenge.
let issued: RecordingChallengeStore;

function mkCore() {
  issued = new RecordingChallengeStore();
  return new WebAuthnCore({
    rpId: "example.com",
    rpName: "Example",
    origin: "https://example.com",
    challengeStore: issued,
    credentialStore: new InMemoryCredentialStore(),
    verifier: new FakeVerifier(),
  });
}

function postJson(url: string, body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

describe("createWebAuthnHandlers", () => {
  let core: WebAuthnCore;

  beforeEach(() => {
    core = mkCore();
  });

  describe("challenge handler", () => {
    it("returns 405 for non-POST", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await challenge(new Request("https://x/challenge", { method: "GET" }));
      expect(res.status).toBe(405);
    });

    it("returns 401 when the session cannot be resolved", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => null });
      const res = await challenge(postJson("https://x/challenge", { mode: "register" }));
      expect(res.status).toBe(401);
    });

    it("falls back to 'unauthorized' when resolveSessionId throws without a message", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => { throw {}; } });
      const res = await challenge(postJson("https://x/challenge", { mode: "authenticate" }));
      expect(res.status).toBe(401);
      expect((await res.json()).error).toBe("unauthorized");
    });

    it("returns 400 for invalid JSON", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await challenge(new Request("https://x/challenge", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "not-json",
      }));
      expect(res.status).toBe(400);
    });

    it("returns a registration option blob for mode=register", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await challenge(postJson("https://x/challenge", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.rp).toEqual({ id: "example.com", name: "Example" });
      // Wire format: user.id is base64url-encoded UTF-8 (matches the
      // PublicKeyCredentialCreationOptionsJSON spec). Round-trip back to
      // confirm the application id reaches the Shell intact.
      expect(decodedUserId(body.user.id)).toBe("u-1");
    });

    it("rejects mode=register without required user fields", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await challenge(postJson("https://x/challenge", {
        mode: "register",
        user: { id: "u-1", name: "" },
      }));
      expect(res.status).toBe(400);
    });

    it("applies normalizeRegistrationUser when configured", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: (_req, proposed) => ({
          ...proposed, id: "server-pinned-id",
        }),
      });
      const res = await challenge(postJson("https://x/challenge", {
        mode: "register",
        user: { id: "spoofed", name: "a@x", displayName: "Alice" },
      }));
      const body = await res.json();
      expect(decodedUserId(body.user.id)).toBe("server-pinned-id");
    });

    it("returns an authentication option blob for mode=authenticate", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await challenge(postJson("https://x/challenge", { mode: "authenticate" }));
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.rpId).toBe("example.com");
      expect(body.allowCredentials).toEqual([]);
    });

    it("returns 400 for an unknown mode", async () => {
      const { challenge } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await challenge(postJson("https://x/challenge", { mode: "invalid" }));
      expect(res.status).toBe(400);
    });
  });

  describe("verify handler", () => {
    it("returns 400 for missing credential in body", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await verify(postJson("https://x/verify", { mode: "register" }));
      expect(res.status).toBe(400);
    });

    it("round-trips a registration end-to-end", async () => {
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: (userId) => ({ id: userId, name: "a@x", displayName: "Alice" }),
      });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.credentialId).toBe("cred-1");
      expect(body.user).toEqual({ id: "u-1", name: "a@x", displayName: "Alice" });
    });

    it("round-trips an authentication end-to-end", async () => {
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: (userId) => ({ id: userId, name: "a@x", displayName: "Alice" }),
      });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      await handlers.challenge(postJson("https://x/c", { mode: "authenticate" }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "authenticate",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), authenticatorData: "a", signature: "s" },
        },
      }));
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.credentialId).toBe("cred-1");
      expect(body.user).toEqual({ id: "u-1", name: "a@x", displayName: "Alice" });
    });

    it("turns verify failures into 400s, not 500s", async () => {
      const handlers = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      // No challenge seeded — verify will reject with "no active challenge".
      // Use non-empty base64url-safe placeholders so the handler's
      // credential-shape validator passes the payload through to the
      // Core (the shape check would otherwise reject clientDataJSON="").
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: { id: "c", rawId: "c", type: "public-key", response: { clientDataJSON: issued.answer(), attestationObject: "YQ" } },
      }));
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toMatch(/no active challenge/);
    });

    it("returns 405 for non-POST verify", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await verify(new Request("https://x/verify", { method: "GET" }));
      expect(res.status).toBe(405);
    });

    it("returns 400 for invalid JSON body", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await verify(new Request("https://x/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "not-json",
      }));
      expect(res.status).toBe(400);
    });

    it("returns 400 for unknown mode", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      const res = await verify(postJson("https://x/verify", {
        mode: "weird",
        credential: { id: "c" },
      }));
      expect(res.status).toBe(400);
    });

    describe("credential shape validation (regression)", () => {
      // Regression: the prior handler passed body.credential straight
      // into the Core. A malformed client payload would burn the
      // challenge slot (take() consumes regardless) before the verifier
      // threw. The shape check up front means the challenge survives
      // and the client can retry with a correct payload.

      async function seedChallenge(): Promise<ReturnType<typeof createWebAuthnHandlers>> {
        const handlers = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
        await handlers.challenge(postJson("https://x/c", {
          mode: "register",
          user: { id: "u-1", name: "a@x", displayName: "Alice" },
        }));
        return handlers;
      }

      it("rejects missing credential.id", async () => {
        const handlers = await seedChallenge();
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: {
            rawId: "cred-1", type: "public-key",
            response: { clientDataJSON: issued.answer(), attestationObject: "YQ" },
          },
        }));
        expect(res.status).toBe(400);
        expect((await res.json()).error).toMatch(/credential\.id/);
      });

      it("rejects non-base64url credential.id", async () => {
        const handlers = await seedChallenge();
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: {
            id: "has@invalid.char", rawId: "cred-1", type: "public-key",
            response: { clientDataJSON: issued.answer(), attestationObject: "YQ" },
          },
        }));
        expect(res.status).toBe(400);
        expect((await res.json()).error).toMatch(/base64url/);
      });

      it("rejects credential.type other than 'public-key'", async () => {
        const handlers = await seedChallenge();
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: {
            id: "cred-1", rawId: "cred-1", type: "something-else",
            response: { clientDataJSON: issued.answer(), attestationObject: "YQ" },
          },
        }));
        expect(res.status).toBe(400);
        expect((await res.json()).error).toMatch(/public-key/);
      });

      it("rejects missing credential.response for register", async () => {
        const handlers = await seedChallenge();
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: { id: "cred-1", rawId: "cred-1", type: "public-key" },
        }));
        expect(res.status).toBe(400);
      });

      it("rejects missing attestationObject for register", async () => {
        const handlers = await seedChallenge();
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: {
            id: "cred-1", rawId: "cred-1", type: "public-key",
            response: { clientDataJSON: issued.answer() },
          },
        }));
        expect(res.status).toBe(400);
        expect((await res.json()).error).toMatch(/attestationObject/);
      });

      it("rejects missing authenticatorData for authenticate", async () => {
        const handlers = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "authenticate",
          credential: {
            id: "cred-1", rawId: "cred-1", type: "public-key",
            response: { clientDataJSON: issued.answer(), signature: "YQ" },
          },
        }));
        expect(res.status).toBe(400);
        expect((await res.json()).error).toMatch(/authenticatorData/);
      });

      it("rejects missing signature for authenticate", async () => {
        const handlers = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
        const res = await handlers.verify(postJson("https://x/v", {
          mode: "authenticate",
          credential: {
            id: "cred-1", rawId: "cred-1", type: "public-key",
            response: { clientDataJSON: issued.answer(), authenticatorData: "YQ" },
          },
        }));
        expect(res.status).toBe(400);
        expect((await res.json()).error).toMatch(/signature/);
      });

      it("does not consume the challenge slot when the shape is invalid", async () => {
        // This is the real regression: a badly-shaped request must NOT
        // force the user to restart the ceremony. After the shape-check
        // rejection the original challenge is still fresh and a
        // well-formed request can succeed.
        const handlers = await seedChallenge();
        // First request: bad shape → 400.
        const bad = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: { id: "nope", rawId: "nope", type: "public-key", response: {} },
        }));
        expect(bad.status).toBe(400);
        // Second request with the correct shape against the SAME
        // session — must succeed because the shape-check did not
        // consume the slot.
        const good = await handlers.verify(postJson("https://x/v", {
          mode: "register",
          credential: {
            id: "cred-1", rawId: "cred-1", type: "public-key",
            response: { clientDataJSON: issued.answer(), attestationObject: "YQ" },
          },
        }));
        expect(good.status).toBe(200);
      });
    });
  });

  describe("session resolution", () => {
    it("supports async resolveSessionId", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: async () => "async-session",
      });
      const res = await challenge(postJson("https://x/c", { mode: "authenticate" }));
      expect(res.status).toBe(200);
    });

    it("honors HttpError(401) thrown from resolveSessionId", async () => {
      const { challenge, verify } = createWebAuthnHandlers(core, {
        resolveSessionId: () => { throw new HttpError(401, "no cookie"); },
      });
      const r1 = await challenge(postJson("https://x/c", { mode: "authenticate" }));
      expect(r1.status).toBe(401);
      expect((await r1.json()).error).toBe("no cookie");
      const r2 = await verify(postJson("https://x/v", { mode: "authenticate", credential: { id: "x" } }));
      expect(r2.status).toBe(401);
    });

    it("defaults to 401 when resolveSessionId throws a plain Error", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => { throw new Error("session decode failed"); },
      });
      const res = await challenge(postJson("https://x/c", { mode: "authenticate" }));
      expect(res.status).toBe(401);
    });
  });

  describe("hook error → HTTP status (regression)", () => {
    // Regression: every exception inside normalizeRegistrationUser /
    // resolveUser used to collapse into the catch's default status,
    // producing a 500 for the README's `requireSignedInUser(req)`
    // pattern. Auth errors should be 401/403, not "server error".

    it("normalizeRegistrationUser → HttpError(401) maps to 401, not 500", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => {
          throw new HttpError(401, "not signed in");
        },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(401);
      expect((await res.json()).error).toBe("not signed in");
    });

    it("normalizeRegistrationUser → HttpError(403) maps to 403", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => {
          throw new HttpError(403, "forbidden");
        },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(403);
    });

    it("normalizeRegistrationUser without a message falls back to 'challenge failed'", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => {
          throw { status: 418 };
        },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(418);
      expect((await res.json()).error).toBe("challenge failed");
    });

    it("plain Error with .status is honored without importing HttpError", async () => {
      const customErr: any = new Error("upstream auth down");
      customErr.status = 503;
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => { throw customErr; },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(503);
    });

    it("genuine internal error without .status still defaults to 500", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => { throw new Error("kaboom"); },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(500);
    });

    it("invalid status numbers on Error are ignored (fallback applies)", async () => {
      // `.status` must be an integer in [400, 600). A garbage value like
      // 99 or "401" should be ignored — otherwise an attacker-influenced
      // error could downgrade a 500 to a 200, etc.
      const garbageErr: any = new Error("x");
      garbageErr.status = 99;
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => { throw garbageErr; },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      expect(res.status).toBe(500);
    });

    it("resolveUser → HttpError(403) on verify is forwarded", async () => {
      // First seed a registration so verify has something to find.
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: () => { throw new HttpError(403, "user disabled"); },
      });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      expect(res.status).toBe(403);
    });

    it("resolveUser plain Error defaults to 500, NOT 400 (regression)", async () => {
      // Regression: the prior shape shared one try/catch between verify
      // (default 400) and resolveUser (application territory, default
      // 500). A DB outage inside resolveUser became a 400 and silently
      // hid the 5xx event from infra alerts. This test pins the split:
      // verify-side errors stay 400, resolveUser-side errors become 500
      // unless the caller supplied a `.status` override.
      //
      // Response body message: under the tightened disclosure policy,
      // plain Errors (no `.status`, not HttpError) collapse to the
      // generic "user lookup failed" string so that internal driver
      // messages (file paths, connection strings) do not leak to
      // unauthenticated callers. Applications wanting to surface
      // "DB connection lost" explicitly must throw an HttpError.
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: () => { throw new Error("DB connection lost"); },
      });
      // Successful verify, then resolveUser blows up.
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      expect(res.status).toBe(500);
      const body = await res.json();
      // Masked — no internal DB error fragments on the wire.
      expect(body.error).toBe("user lookup failed");
    });

    it("verify failure on a happy resolveUser still returns 400 (regression — split is symmetric)", async () => {
      // The mirror case: verify fails (no challenge seeded), and
      // resolveUser is configured but never reached. Default must
      // remain 400 — the new split must not bleed the 500 default
      // from the resolveUser path back into the verify path.
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: (id) => ({ id, name: "n", displayName: "D" }),
      });
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "authenticate",
        credential: {
          id: "missing-cred", rawId: "missing-cred", type: "public-key",
          response: { clientDataJSON: issued.answer(), authenticatorData: "a", signature: "s" },
        },
      }));
      expect(res.status).toBe(400);
    });

    it("resolveUser returning null becomes user: null in the response", async () => {
      // Edge case the new code now spells out via `?? null` — async
      // resolveUser implementations often return `undefined` when not
      // found, which used to coerce into the response body literally
      // as `undefined` (dropped by JSON.stringify). Always serialize as
      // null so consumers see a stable shape.
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: () => undefined as any,
      });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      const body = await res.json();
      expect(body).toEqual({ credentialId: "cred-1", user: null });
    });

    it("invalid status from resolveUser is ignored (defaults to 500)", async () => {
      const garbage: any = new Error("x");
      garbage.status = "401";  // string, not number → invalid
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: () => { throw garbage; },
      });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      expect(res.status).toBe(500);
    });

    it("returns 401 for verify when the session cannot be resolved", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => null });
      const res = await verify(postJson("https://x/v", {
        mode: "authenticate",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), authenticatorData: "a", signature: "s" },
        },
      }));
      expect(res.status).toBe(401);
      expect((await res.json()).error).toBe("session required");
    });

    it("falls back to 'unauthorized' for verify when resolveSessionId throws without a message", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => { throw {}; } });
      const res = await verify(postJson("https://x/v", {
        mode: "authenticate",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), authenticatorData: "a", signature: "s" },
        },
      }));
      expect(res.status).toBe(401);
      expect((await res.json()).error).toBe("unauthorized");
    });

    it("returns null user on successful authenticate verify when resolveUser is omitted", async () => {
      const handlers = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      await handlers.challenge(postJson("https://x/c", { mode: "authenticate" }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "authenticate",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), authenticatorData: "a", signature: "s" },
        },
      }));
      expect(res.status).toBe(200);
      expect((await res.json()).user).toBeNull();
    });

    it("falls back to 'user lookup failed' when resolveUser throws an opaque value", async () => {
      // Updated: opaque throws from resolveUser now correctly land in the
      // 500/"user lookup failed" path (previously they were collapsed
      // into the verify path's 400/"verify failed" — the very bug the
      // try-block split fixes).
      const handlers = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        resolveUser: () => { throw {}; },
      });
      await handlers.challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      expect(res.status).toBe(500);
      expect((await res.json()).error).toBe("user lookup failed");
    });

    it("an opaque value thrown by the verifier is a refusal, answered with the fixed wording", async () => {
      // Symmetric companion to the above: what a verifier throws is its
      // verdict on the response, so it stays a 400 and the resolveUser
      // default must not bleed backwards.
      const opaqueCore = new WebAuthnCore({
        rpId: "example.com", rpName: "Example", origin: "https://example.com",
        challengeStore: issued = new RecordingChallengeStore(),
        credentialStore: new InMemoryCredentialStore(),
        verifier: {
          async verifyRegistration() { throw {}; },
          async verifyAuthentication() { throw {}; },
        },
      });
      // Seed a challenge so the verify path makes it past the slot lookup.
      await opaqueCore.createRegistrationChallenge("s1", { id: "u-1", name: "n", displayName: "D" });
      const handlers = createWebAuthnHandlers(opaqueCore, { resolveSessionId: () => "s1" });
      const res = await handlers.verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "cred-1", rawId: "cred-1", type: "public-key",
          response: { clientDataJSON: issued.answer(), attestationObject: "a" },
        },
      }));
      expect(res.status).toBe(400);
      expect((await res.json()).error).toMatch(/registration could not be verified/);
    });
  });

  describe("resolveAuthenticationUserId (regression — enumeration)", () => {
    // Regression: the prior handler passed body.userId straight into the
    // Core's authenticate-challenge path, surfacing the user's credential
    // ids and transports in `allowCredentials`. An unauthenticated caller
    // could enumerate arbitrary userIds and learn (a) whether the user
    // had a passkey, (b) the credential ids, (c) the transport (e.g.
    // "internal" → platform authenticator). The current handler ignores
    // body.userId by default and only honors a userId returned by the
    // resolveAuthenticationUserId hook.

    async function seedCredsFor(userId: string, store: InMemoryCredentialStore): Promise<void> {
      await store.put({
        credentialId: `cred-${userId}`, userId, publicKey: "pk",
        counter: 0, transports: ["internal"], createdAt: Date.now(),
      });
    }

    it("ignores client-supplied userId by default — allowCredentials is empty", async () => {
      // Seed a victim whose credentials would be exposed if the handler
      // trusted the client's userId.
      const credentialStore = new InMemoryCredentialStore();
      await seedCredsFor("victim", credentialStore);
      const c = new WebAuthnCore({
        rpId: "example.com", rpName: "Example", origin: "https://example.com",
        challengeStore: new RecordingChallengeStore(),
        credentialStore,
        verifier: new FakeVerifier(),
      });
      const { challenge } = createWebAuthnHandlers(c, { resolveSessionId: () => "anon" });
      const res = await challenge(postJson("https://x/c", {
        mode: "authenticate",
        userId: "victim",
      }));
      const body = await res.json();
      // Empty list — the attacker learned nothing about "victim".
      expect(body.allowCredentials).toEqual([]);
    });

    it("honors a userId returned by resolveAuthenticationUserId", async () => {
      const credentialStore = new InMemoryCredentialStore();
      await seedCredsFor("alice", credentialStore);
      const c = new WebAuthnCore({
        rpId: "example.com", rpName: "Example", origin: "https://example.com",
        challengeStore: new RecordingChallengeStore(),
        credentialStore,
        verifier: new FakeVerifier(),
      });
      const { challenge } = createWebAuthnHandlers(c, {
        resolveSessionId: () => "s1",
        resolveAuthenticationUserId: () => "alice",  // signed-in session
      });
      const res = await challenge(postJson("https://x/c", { mode: "authenticate" }));
      const body = await res.json();
      expect(body.allowCredentials.map((c: any) => c.id)).toEqual(["cred-alice"]);
    });

    it("hook receives the (untrusted) requested userId from the body", async () => {
      const c = mkCore();
      let receivedRequested: string | undefined;
      const { challenge } = createWebAuthnHandlers(c, {
        resolveSessionId: () => "s1",
        resolveAuthenticationUserId: (_req, requestedUserId) => {
          receivedRequested = requestedUserId;
          return null;  // refuse — keep it usernameless
        },
      });
      await challenge(postJson("https://x/c", { mode: "authenticate", userId: "spoofed" }));
      expect(receivedRequested).toBe("spoofed");
    });

    it("hook returning null forces usernameless even when client sent a userId", async () => {
      const credentialStore = new InMemoryCredentialStore();
      await seedCredsFor("victim", credentialStore);
      const c = new WebAuthnCore({
        rpId: "example.com", rpName: "Example", origin: "https://example.com",
        challengeStore: new RecordingChallengeStore(),
        credentialStore,
        verifier: new FakeVerifier(),
      });
      const { challenge } = createWebAuthnHandlers(c, {
        resolveSessionId: () => "s1",
        resolveAuthenticationUserId: () => null,
      });
      const res = await challenge(postJson("https://x/c", { mode: "authenticate", userId: "victim" }));
      const body = await res.json();
      expect(body.allowCredentials).toEqual([]);
    });

    it("hook can throw HttpError to fail fast on mismatch", async () => {
      const c = mkCore();
      const { challenge } = createWebAuthnHandlers(c, {
        resolveSessionId: () => "s1",
        resolveAuthenticationUserId: (_req, requestedUserId) => {
          if (requestedUserId !== "alice") throw new HttpError(403, "step-up requires the same user");
          return "alice";
        },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "authenticate", userId: "spoofed",
      }));
      expect(res.status).toBe(403);
      expect((await res.json()).error).toMatch(/step-up/);
    });

    it("supports an async hook", async () => {
      const credentialStore = new InMemoryCredentialStore();
      await seedCredsFor("alice", credentialStore);
      const c = new WebAuthnCore({
        rpId: "example.com", rpName: "Example", origin: "https://example.com",
        challengeStore: new RecordingChallengeStore(),
        credentialStore,
        verifier: new FakeVerifier(),
      });
      const { challenge } = createWebAuthnHandlers(c, {
        resolveSessionId: () => "s1",
        resolveAuthenticationUserId: async () => "alice",
      });
      const res = await challenge(postJson("https://x/c", { mode: "authenticate" }));
      const body = await res.json();
      expect(body.allowCredentials.map((c: any) => c.id)).toEqual(["cred-alice"]);
    });
  });

  describe("listExistingCredentials (regression)", () => {
    // Regression: the prior handler did not pass excludeCredentials at
    // all, so the README server setup could not actually leverage the
    // browser's "you've already registered this device" UX. The hook
    // below threads the existing credentialIds through to the option
    // blob, and the Core also enforces a server-side duplicate guard
    // at verify time.

    it("plumbs returned credentialIds into the option blob's excludeCredentials", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        listExistingCredentials: (_req, userId) => {
          expect(userId).toBe("u-1");
          return ["existing-cred-a", "existing-cred-b"];
        },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const body = await res.json();
      expect(body.excludeCredentials.map((c: any) => c.id).sort())
        .toEqual(["existing-cred-a", "existing-cred-b"]);
    });

    it("supports an async hook", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        listExistingCredentials: async () => ["from-db-1"],
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const body = await res.json();
      expect(body.excludeCredentials).toEqual([{ id: "from-db-1", type: "public-key" }]);
    });

    it("handler omits excludeCredentials when no hook is configured", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u-1", name: "a@x", displayName: "Alice" },
      }));
      const body = await res.json();
      expect(body.excludeCredentials).toEqual([]);
    });
  });

  describe("Cycle 9: status range & shape guards", () => {
    // Round 2 #1 — `_statusFromError` previously accepted [100, 600),
    // letting a thrown Error with status: 200/302 surface as a success
    // response. The narrowed window [400, 600) means those values are
    // ignored and the endpoint's own default (401/500) applies.
    it("ignores .status values below 400 on thrown hook errors", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => {
          const err: any = new Error("sneaky");
          err.status = 200;  // would previously surface as 200 OK
          throw err;
        },
      });
      const res = await challenge(postJson("https://x/c", { mode: "register" }));
      expect(res.status).toBe(401);   // default for resolveSessionId throws
      // Message-surface: a .status outside the valid window means the
      // error is no longer "application-explicit", so the generic
      // fallback must apply — no internal message leakage either.
      expect((await res.json()).error).toBe("unauthorized");
    });

    it("ignores .status: 302 on thrown hook errors (no redirect on failure paths)", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1",
        normalizeRegistrationUser: () => {
          const err: any = new Error("moved");
          err.status = 302;
          throw err;
        },
      });
      const res = await challenge(postJson("https://x/c", {
        mode: "register",
        user: { id: "u", name: "n", displayName: "d" },
      }));
      expect(res.status).toBe(500);
    });

    it("continues to honor .status values in [400, 600)", async () => {
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => {
          const err: any = new Error("csrf");
          err.status = 403;
          throw err;
        },
      });
      const res = await challenge(postJson("https://x/c", { mode: "register" }));
      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("csrf");
    });

    // Round 2 #9 — credential.id must equal credential.rawId (both are
    // encodings of the same credential id bytes per WebAuthn spec).
    it("rejects verify when credential.id and credential.rawId disagree", async () => {
      const { verify } = createWebAuthnHandlers(core, { resolveSessionId: () => "s1" });
      // No challenge in-flight for this session but the shape check
      // runs FIRST, so the response exercises the shape path.
      const res = await verify(postJson("https://x/v", {
        mode: "register",
        credential: {
          id: "abc", rawId: "xyz", type: "public-key",
          response: { clientDataJSON: "cd", attestationObject: "att" },
        },
      }));
      expect(res.status).toBe(400);
      expect((await res.json()).error).toMatch(/id and credential\.rawId must be equal/);
    });
  });

  describe("registration needs somebody to decide whose account it is", () => {
    const body = { mode: "register", user: { id: "victim", name: "v", displayName: "V" } };

    it("is refused without normalizeRegistrationUser, and the operator learns why", async () => {
      const seen: any[] = [];
      const listExistingCredentials = vi.fn(() => ["cred-of-victim"]);
      const { challenge } = create(core, {
        resolveSessionId: () => "s1", listExistingCredentials,
        onError: (e, c) => { seen.push([e, c]); },
      });
      const res = await challenge(postJson("https://x/c", body));
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: "registration is not enabled" });
      expect(listExistingCredentials).not.toHaveBeenCalled();
      expect(issued.keys).toEqual([]);
      expect(seen[0][0].cause.message).toMatch(/normalizeRegistrationUser/);
      expect(seen[0][1]).toMatchObject({ endpoint: "challenge", status: 403 });
    });

    it("sign-in works without it", async () => {
      const { challenge } = create(core, { resolveSessionId: () => "s1" });
      expect((await challenge(postJson("https://x/c", { mode: "authenticate" }))).status).toBe(200);
    });

    it.each([{ id: 1, name: "n", displayName: "d" }, { id: {}, name: "n", displayName: "d" }, "alice", null])(
      "answers 400 for the proposed user %j, which is the client's mistake",
      async (user) => {
        const hook = vi.fn();
        const { challenge } = create(core, { resolveSessionId: () => "s1", normalizeRegistrationUser: hook });
        expect((await challenge(postJson("https://x/c", { mode: "register", user }))).status).toBe(400);
        expect(hook).not.toHaveBeenCalled();
      },
    );
  });

  describe("a hook that breaks its contract", () => {
    const post = async (options: Partial<CreateWebAuthnHandlersOptions>, body: unknown) => {
      const errors: any[] = [];
      const { challenge } = createWebAuthnHandlers(core, {
        resolveSessionId: () => "s1", onError: (e) => { errors.push(e); }, ...options,
      });
      const res = await challenge(postJson("https://x/c", body));
      return { status: res.status, body: await res.json(), errors };
    };
    const signIn = { mode: "authenticate", userId: "alice" };

    it.each([undefined, "", 42])(
      "resolveAuthenticationUserId returning %j does not fall back to a usernameless sign-in",
      async (value) => {
        const r = await post({ resolveAuthenticationUserId: () => value as any }, signIn);
        expect(r.status).toBe(500);
        expect(r.body).toEqual({ error: "challenge failed" });
        expect(r.errors[0].message).toMatch(/must return a user id, or null/);
      },
    );

    it("resolveSessionId returning a Response is not taken for a session", async () => {
      const r = await post({ resolveSessionId: () => new Response("no", { status: 403 }) as any }, signIn);
      expect(r.status).toBe(500);
      expect(r.body).toEqual({ error: "unauthorized" });
      expect(r.errors[0].message).toMatch(/resolveSessionId must return a string or null/);
    });

    it("normalizeRegistrationUser returning nothing is named", async () => {
      const r = await post(
        { normalizeRegistrationUser: () => undefined as any },
        { mode: "register", user: { id: "u", name: "n", displayName: "d" } },
      );
      expect(r.status).toBe(500);
      expect(r.errors[0].message).toMatch(/normalizeRegistrationUser must return a user/);
    });
  });

  describe("verify: refused, not decided, and signed in", () => {
    const register = async (handlers: ReturnType<typeof create>, id = "cred-1") => {
      await handlers.challenge(postJson("https://x/c", { mode: "register", user: { id: "u-1", name: "n", displayName: "D" } }));
      return handlers.verify(postJson("https://x/v", { mode: "register", credential: {
        id, rawId: id, type: "public-key", response: { clientDataJSON: issued.answer(), attestationObject: "a" },
      } }));
    };
    const signIn = async (handlers: ReturnType<typeof create>, id = "cred-1") => {
      await handlers.challenge(postJson("https://x/c", { mode: "authenticate" }));
      return handlers.verify(postJson("https://x/v", { mode: "authenticate", credential: {
        id, rawId: id, type: "public-key",
        response: { clientDataJSON: issued.answer(), authenticatorData: "a", signature: "s" },
      } }));
    };
    const mk = (verifier: Partial<IWebAuthnVerifier> = {}, store = new InMemoryCredentialStore()) => new WebAuthnCore({
      rpId: "example.com", rpName: "Example", origin: "https://example.com",
      challengeStore: issued = new RecordingChallengeStore(), credentialStore: store,
      verifier: Object.assign(new FakeVerifier(), verifier),
    });

    it("answers a bad signature exactly like an unknown credential", async () => {
      const reasons: any[] = [];
      const handlers = createWebAuthnHandlers(mk({
        verifyAuthentication: async () => { throw new Error("signature mismatch"); },
      }), { resolveSessionId: () => "s1", onError: (e: any, c) => { reasons.push([e.cause.message, c.status]); } });
      await register(handlers);
      const known = await signIn(handlers);
      const unknown = await signIn(handlers, "cred-2");
      expect(known.status).toBe(unknown.status);
      expect(await known.text()).toBe(await unknown.text());
      // The operator still sees the difference.
      expect(reasons).toEqual([["signature mismatch", 400], ["unknown credential cred-2", 400]]);
    });

    it.each(["getById", "put"] as const)("answers 500 when credentialStore.%s fails, without the detail", async (method) => {
      const store = new InMemoryCredentialStore();
      const errors: any[] = [];
      const handlers = createWebAuthnHandlers(mk({}, store), {
        resolveSessionId: () => "s1", onError: (e, c) => { errors.push([e, c.endpoint, c.status]); },
      });
      const down = new Error("ECONNREFUSED 10.0.0.5:5432");
      store[method] = async () => { throw down; };
      const res = await register(handlers);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "verify failed" });
      expect(errors).toEqual([[down, "verify", 500]]);
    });

    it("answers 500 when the verifier cannot run, and keeps the detail off the wire", async () => {
      const missing = Object.assign(new Error("@simplewebauthn/server is not installed"), { status: 500, clientVisible: false });
      const handlers = createWebAuthnHandlers(mk({ verifyRegistration: async () => { throw missing; } }), {
        resolveSessionId: () => "s1",
      });
      const res = await register(handlers);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "verify failed" });
    });

    it("sends three members of what resolveUser returns, not the row", async () => {
      const handlers = createWebAuthnHandlers(mk(), {
        resolveSessionId: () => "s1",
        resolveUser: (id) => ({ id, name: "n", displayName: "D", passwordHash: "$2b$", totp: "x" }),
      });
      expect((await (await register(handlers)).json()).user).toEqual({ id: "u-1", name: "n", displayName: "D" });
    });

    it("answers 500 for a row without them, rather than 200 that the element refuses", async () => {
      const errors: any[] = [];
      const handlers = createWebAuthnHandlers(mk(), {
        resolveSessionId: () => "s1", resolveUser: (id) => ({ id, email: "a@x" }) as any,
        onError: (e) => { errors.push(e); },
      });
      const res = await register(handlers);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "user lookup failed" });
      expect(errors[0].message).toMatch(/resolveUser must return/);
    });

    it.each([null, undefined])("refuses a sign-in whose user is gone (resolveUser returned %s)", async (gone) => {
      const onAuthenticated = vi.fn();
      const handlers = createWebAuthnHandlers(mk(), {
        resolveSessionId: () => "s1", resolveUser: () => gone, onAuthenticated,
      });
      expect((await register(handlers)).status).toBe(200);
      const res = await signIn(handlers);
      expect(res.status).toBe(400);
      expect((await res.json()).error).toMatch(/not recognized for this session/);
      expect(onAuthenticated).not.toHaveBeenCalled();
    });

    it("calls onAuthenticated after a sign-in only, and adds its headers to the answer", async () => {
      const calls: any[] = [];
      const handlers = createWebAuthnHandlers(mk(), {
        resolveSessionId: () => "s1", resolveUser: (id) => ({ id, name: "n", displayName: "D" }),
        onAuthenticated: async (request, result) => {
          calls.push([request.url, result]);
          return { "x-session": "new", "content-type": "text/plain" };
        },
      });
      const registered = await register(handlers);
      expect(calls).toEqual([]);
      expect(registered.headers.get("x-session")).toBeNull();

      const res = await signIn(handlers);
      expect(res.status).toBe(200);
      expect(calls).toEqual([["https://x/v", {
        userId: "u-1", credentialId: "cred-1", user: { id: "u-1", name: "n", displayName: "D" },
      }]]);
      expect(res.headers.get("x-session")).toBe("new");
      expect(res.headers.get("content-type")).toBe("application/json");
    });

    it("fails the sign-in when onAuthenticated throws", async () => {
      const handlers = createWebAuthnHandlers(mk(), {
        resolveSessionId: () => "s1", onAuthenticated: () => { throw new Error("session store down"); },
      });
      await register(handlers);
      const res = await signIn(handlers);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "sign-in failed" });
    });

    it.each([
      ["throws", () => { throw new Error("logger"); }],
      ["rejects", () => Promise.reject(new Error("logger"))],
    ])("does not let an onError that %s change the answer", async (_name, onError) => {
      const handlers = createWebAuthnHandlers(mk(), { resolveSessionId: () => "s1", onError });
      expect((await signIn(handlers)).status).toBe(400);
    });
  });
});
