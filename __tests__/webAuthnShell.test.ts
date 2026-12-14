import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { WebAuthn } from "../src/components/WebAuthn";
import { encode } from "../src/codec/base64url";

// Register once globally. Each test uses a fresh element instance; the
// element class itself is shared.
if (!customElements.get("passkey-auth")) {
  customElements.define("passkey-auth", WebAuthn);
}

// happy-dom exposes `navigator.credentials` as a read-only getter, so a
// direct `navigator.credentials = ...` throws. Installing a writable
// data property here flips it to an ordinary slot that tests can stub
// via `stubCredentials(mock)`.
function stubCredentials(mock: any): void {
  Object.defineProperty(navigator, "credentials", {
    value: mock,
    writable: true,
    configurable: true,
  });
}

/** Minimal fake PublicKeyCredential for registration responses. */
function fakeAttestationCredential(): any {
  return {
    id: "cred-1",
    rawId: new Uint8Array([1, 2, 3, 4]).buffer,
    type: "public-key",
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: new Uint8Array([9, 9]).buffer,
      attestationObject: new Uint8Array([8, 8]).buffer,
      getTransports: () => ["internal"],
    },
  };
}

function fakeAssertionCredential(): any {
  return {
    id: "cred-1",
    rawId: new Uint8Array([1, 2, 3, 4]).buffer,
    type: "public-key",
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: new Uint8Array([9, 9]).buffer,
      authenticatorData: new Uint8Array([7, 7]).buffer,
      signature: new Uint8Array([6, 6]).buffer,
      userHandle: new Uint8Array([5, 5]).buffer,
    },
  };
}

/** Create a ready-to-run `<passkey-auth>` attached to document.body. */
function mkElement(attrs: Record<string, string>): WebAuthn {
  const el = document.createElement("passkey-auth") as WebAuthn;
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  document.body.appendChild(el);
  return el;
}

describe("<passkey-auth> shell", () => {
  let origFetch: typeof globalThis.fetch;

  beforeEach(() => {
    origFetch = globalThis.fetch;
    // Provide a permissive default credentials mock so tests that do not
    // care about the authenticator response still pass the precondition
    // check in `_runCeremony`.
    stubCredentials({ create: vi.fn(), get: vi.fn() });
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
    // Reset to a neutral mock rather than trying to restore the original
    // getter — happy-dom's initial getter cannot be re-installed.
    stubCredentials({});
    document.body.innerHTML = "";
  });

  describe("wcBindable declaration", () => {
    it("exposes status/credentialId/user/error/trigger + start/abort commands", () => {
      const decl = WebAuthn.wcBindable;
      expect(decl.protocol).toBe("wc-bindable");
      expect(decl.version).toBe(1);
      expect(decl.properties.map(p => p.name))
        .toEqual(["status", "credentialId", "user", "error", "trigger"]);
      expect(decl.commands!.map(c => c.name)).toEqual(["start", "abort"]);
    });
  });

  describe("attribute mapping", () => {
    it("has no default mode, and defaults timeout to 60000", () => {
      const el = mkElement({});
      expect(el.mode).toBe("");
      expect(el.timeout).toBe(60_000);
    });

    it("reads valid mode values", () => {
      const el = mkElement({ mode: "authenticate" });
      expect(el.mode).toBe("authenticate");
    });

    it("parses positive finite timeout", () => {
      const el = mkElement({ timeout: "12000" });
      expect(el.timeout).toBe(12_000);
    });

    it("falls back to default timeout for zero, negative, or NaN", () => {
      expect(mkElement({ timeout: "0" }).timeout).toBe(60_000);
      expect(mkElement({ timeout: "-5" }).timeout).toBe(60_000);
      expect(mkElement({ timeout: "abc" }).timeout).toBe(60_000);
    });

    it("does NOT expose rp-id / user-verification / attestation as Shell attributes (regression — server-authoritative)", () => {
      // Case C: the challenge option blob is the authoritative source
      // for rpId, userVerification, and attestation. Exposing them as
      // Shell inputs would let a compromised page override server-issued
      // values — e.g. downgrade userVerification from "required" to
      // "discouraged" or force attestation to "none". Explicitly pin
      // that the Shell class does NOT define these getters/setters and
      // wcBindable does not declare the inputs.
      const el = mkElement({
        "rp-id": "anything",
        "user-verification": "required",
        attestation: "direct",
      });
      expect((el as any).rpId).toBeUndefined();
      expect((el as any).userVerification).toBeUndefined();
      expect((el as any).attestation).toBeUndefined();
      const inputNames = (WebAuthn.wcBindable.inputs ?? []).map((i) => i.name);
      expect(inputNames).not.toContain("rpId");
      expect(inputNames).not.toContain("userVerification");
      expect(inputNames).not.toContain("attestation");
    });

    it("property setters reflect to attributes", () => {
      const el = mkElement({});
      el.mode = "authenticate";
      el.challengeUrl = "/challenge";
      el.verifyUrl = "/verify";
      el.userId = "u-1";
      el.userName = "alice@example.com";
      el.userDisplayName = "Alice";
      el.timeout = 1234;
      expect(el.getAttribute("mode")).toBe("authenticate");
      expect(el.getAttribute("challenge-url")).toBe("/challenge");
      expect(el.getAttribute("verify-url")).toBe("/verify");
      expect(el.getAttribute("user-id")).toBe("u-1");
      expect(el.getAttribute("user-name")).toBe("alice@example.com");
      expect(el.getAttribute("user-display-name")).toBe("Alice");
      expect(el.getAttribute("timeout")).toBe("1234");
    });
  });

  describe("start() — registration flow", () => {
    it("runs challenge → create() → verify and lands on completed", async () => {
      const el = mkElement({
        mode: "register",
        "challenge-url": "/challenge",
        "verify-url": "/verify",
        "user-id": "u-1", "user-name": "a@x", "user-display-name": "Alice",
      });

      const challengeOptions = {
        rp: { id: "example.com", name: "Example" },
        user: { id: encode(new TextEncoder().encode("u-1")), name: "a@x", displayName: "Alice" },
        challenge: encode(new Uint8Array([1, 2, 3])),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        timeout: 60_000,
      };
      const fetchMock = vi.fn()
        .mockResolvedValueOnce({
          ok: true, json: async () => challengeOptions,
        })
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ credentialId: "cred-1", user: { id: "u-1", name: "a@x", displayName: "Alice" } }),
        });
      globalThis.fetch = fetchMock as any;

      const createMock = vi.fn().mockResolvedValue(fakeAttestationCredential());
      stubCredentials({ create: createMock, get: vi.fn() });

      const statuses: string[] = [];
      el.addEventListener("passkey-auth:status-changed", (e: any) => statuses.push(e.detail));

      await el.start();

      expect(statuses).toEqual(["challenging", "creating", "verifying", "completed"]);
      expect(el.status).toBe("completed");
      expect(el.credentialId).toBe("cred-1");
      expect(el.user).toEqual({ id: "u-1", name: "a@x", displayName: "Alice" });

      // Sanity-check the challenge-url body.
      const challengeCall = fetchMock.mock.calls[0];
      expect(challengeCall[0]).toBe("/challenge");
      const chBody = JSON.parse(challengeCall[1].body);
      expect(chBody.mode).toBe("register");
      expect(chBody.user).toEqual({ id: "u-1", name: "a@x", displayName: "Alice" });

      // The navigator.credentials.create() call received decoded buffers.
      expect(createMock).toHaveBeenCalledOnce();
      const createArgs = createMock.mock.calls[0][0];
      expect(createArgs.publicKey.challenge).toBeInstanceOf(Uint8Array);
      expect(createArgs.publicKey.user.id).toBeInstanceOf(Uint8Array);

      // The verify body carries base64url-encoded buffers.
      const verifyCall = fetchMock.mock.calls[1];
      expect(verifyCall[0]).toBe("/verify");
      const verifyBody = JSON.parse(verifyCall[1].body);
      expect(verifyBody.mode).toBe("register");
      expect(verifyBody.credential.id).toBe("cred-1");
      expect(verifyBody.credential.response.attestationObject).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(verifyBody.credential.response.transports).toEqual(["internal"]);
    });

    it("fails fast when user-* attributes are missing in register mode", async () => {
      const el = mkElement({
        mode: "register",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn() as any;

      await expect(el.start()).rejects.toThrow(/user-id/);
      expect(el.status).toBe("error");
      expect(globalThis.fetch).not.toHaveBeenCalled();
    });

    it("passes excludeCredentials through to navigator.credentials.create", async () => {
      const el = mkElement({
        mode: "register",
        "challenge-url": "/challenge",
        "verify-url": "/verify",
        "user-id": "u-1", "user-name": "a@x", "user-display-name": "Alice",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            rp: { id: "example.com", name: "Example" },
            user: { id: encode(new TextEncoder().encode("u-1")), name: "a@x", displayName: "Alice" },
            challenge: encode(new Uint8Array([1, 2, 3])),
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            excludeCredentials: [{ id: encode(new Uint8Array([4, 5])), type: "public-key", transports: ["usb"] }],
          }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) }) as any;
      const createMock = vi.fn().mockResolvedValue(fakeAttestationCredential());
      stubCredentials({ create: createMock, get: vi.fn() });
      await el.start();
      const arg = createMock.mock.calls[0][0];
      expect(Array.from(arg.publicKey.excludeCredentials[0].id)).toEqual([4, 5]);
      expect(arg.publicKey.excludeCredentials[0].transports).toEqual(["usb"]);
    });

    it("throws when navigator.credentials.create returns null", async () => {
      const el = mkElement({
        mode: "register",
        "challenge-url": "/challenge",
        "verify-url": "/verify",
        "user-id": "u-1", "user-name": "a@x", "user-display-name": "Alice",
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          rp: { id: "example.com", name: "Example" },
          user: { id: encode(new TextEncoder().encode("u-1")), name: "a@x", displayName: "Alice" },
          challenge: encode(new Uint8Array([1, 2, 3])),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        }),
      }) as any;
      stubCredentials({ create: vi.fn().mockResolvedValue(null), get: vi.fn() });
      await expect(el.start()).rejects.toThrow(/create\(\) returned null/);
    });
  });

  describe("start() — authentication flow", () => {
    it("runs challenge → get() → verify and emits correct status progression", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/challenge", "verify-url": "/verify",
      });

      const challengeOptions = {
        challenge: encode(new Uint8Array([9, 9])),
        timeout: 60_000,
        rpId: "example.com",
        allowCredentials: [],
        userVerification: "preferred",
      };
      const fetchMock = vi.fn()
        .mockResolvedValueOnce({ ok: true, json: async () => challengeOptions })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      globalThis.fetch = fetchMock as any;

      const getMock = vi.fn().mockResolvedValue(fakeAssertionCredential());
      stubCredentials({ create: vi.fn(), get: getMock });

      const statuses: string[] = [];
      el.addEventListener("passkey-auth:status-changed", (e: any) => statuses.push(e.detail));

      await el.start();

      expect(statuses).toEqual(["challenging", "asserting", "verifying", "completed"]);
      expect(el.credentialId).toBe("cred-1");
      expect(getMock).toHaveBeenCalledOnce();

      const verifyBody = JSON.parse(fetchMock.mock.calls[1][1].body);
      expect(verifyBody.credential.response.signature).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(verifyBody.credential.response.userHandle).toBeDefined();
    });

    it("includes userId in the challenge body when targeted", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
        "user-id": "u-42",
      });
      const fetchMock = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      globalThis.fetch = fetchMock as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      await el.start();

      const chBody = JSON.parse(fetchMock.mock.calls[0][1].body);
      expect(chBody.userId).toBe("u-42");
    });

    it("passes allowCredentials through to navigator.credentials.get", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            challenge: encode(new Uint8Array([1])),
            rpId: "x",
            allowCredentials: [{ id: encode(new Uint8Array([9, 8])), type: "public-key", transports: ["internal"] }],
          }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) }) as any;
      const getMock = vi.fn().mockResolvedValue(fakeAssertionCredential());
      stubCredentials({ get: getMock, create: vi.fn() });
      await el.start();
      const arg = getMock.mock.calls[0][0];
      expect(Array.from(arg.publicKey.allowCredentials[0].id)).toEqual([9, 8]);
      expect(arg.publicKey.allowCredentials[0].transports).toEqual(["internal"]);
    });

    it("throws when navigator.credentials.get returns null", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x" }),
      }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(null), create: vi.fn() });
      await expect(el.start()).rejects.toThrow(/get\(\) returned null/);
    });

    it("falls back to statusText when verify returns an empty body", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({
          ok: false,
          status: 400,
          statusText: "Bad Request",
          text: async () => { throw new Error("no body"); },
        }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()), create: vi.fn() });
      await expect(el.start()).rejects.toThrow(/Bad Request/);
    });
  });

  describe("error handling", () => {
    it("surfaces a non-OK challenge response and lands in error", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: false, status: 401, statusText: "Unauthorized",
        text: async () => "",
      }) as any;

      await expect(el.start()).rejects.toThrow(/challenge request failed \(401\)/);
      expect(el.status).toBe("error");
    });

    it("falls back to challenge statusText when the challenge error body is unreadable", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        text: async () => { throw new Error("no body"); },
      }) as any;

      await expect(el.start()).rejects.toThrow(/Unauthorized/);
      expect(el.status).toBe("error");
    });

    it("surfaces a non-OK verify response", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({
          ok: false, status: 400, statusText: "bad",
          text: async () => "verify rejected",
        }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      await expect(el.start()).rejects.toThrow(/verify request failed \(400\)/);
      expect(el.status).toBe("error");
    });

    it("surfaces NotAllowedError from navigator.credentials and reaches error", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
      }) as any;
      stubCredentials({
        get: vi.fn().mockRejectedValue(new DOMException("user dismissed", "NotAllowedError")),
      });

      await expect(el.start()).rejects.toThrow(/user dismissed/);
      expect(el.status).toBe("error");
      expect(el.error).toBeInstanceOf(DOMException);
    });

    it("fails when challenge-url is missing", async () => {
      const el = mkElement({ mode: "authenticate", "verify-url": "/v" });
      await expect(el.start()).rejects.toThrow(/challenge-url/);
      expect(el.status).toBe("error");
    });

    it("fails when verify-url is missing", async () => {
      const el = mkElement({ mode: "authenticate", "challenge-url": "/c" });
      await expect(el.start()).rejects.toThrow(/verify-url/);
      expect(el.status).toBe("error");
    });

    it("fails when navigator.credentials is not available", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      stubCredentials(undefined);
      await expect(el.start()).rejects.toThrow(/navigator\.credentials/);
      expect(el.status).toBe("error");
    });
  });

  describe("trigger property", () => {
    it("runs start() when set to true and resets to false on completion", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      const fetchMock = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      globalThis.fetch = fetchMock as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      const triggerEvents: boolean[] = [];
      el.addEventListener("passkey-auth:trigger-changed", (e: any) => triggerEvents.push(e.detail));

      el.trigger = true;
      // Flush microtasks until the ceremony finishes.
      await new Promise(r => setTimeout(r, 10));

      expect(triggerEvents[0]).toBe(true);
      expect(triggerEvents.at(-1)).toBe(false);
      expect(el.trigger).toBe(false);
      expect(el.status).toBe("completed");
    });

    it("ignores redundant true→true writes", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValue({ ok: true, json: async () => ({ credentialId: "cred-1" }) }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      const triggerEvents: boolean[] = [];
      el.addEventListener("passkey-auth:trigger-changed", (e: any) => triggerEvents.push(e.detail));

      el.trigger = true;
      el.trigger = true; // no-op while already true
      await new Promise(r => setTimeout(r, 10));

      // One true, one false — the redundant write must not double-emit.
      expect(triggerEvents.filter(v => v === true)).toHaveLength(1);
    });

    it("swallows trigger-start failures and still resets trigger to false", async () => {
      const el = mkElement({ mode: "authenticate" });
      const triggerEvents: boolean[] = [];
      el.addEventListener("passkey-auth:trigger-changed", (e: any) => triggerEvents.push(e.detail));

      el.trigger = true;
      await new Promise(r => setTimeout(r, 10));

      expect(triggerEvents[0]).toBe(true);
      expect(triggerEvents.at(-1)).toBe(false);
      expect(el.trigger).toBe(false);
      expect(el.status).toBe("error");
    });

    it("true→false cancels an in-flight ceremony (regression — previously a no-op)", async () => {
      // Regression: the prior setter treated true→false as a no-op,
      // leaving a framework bound to `trigger` with no declarative way
      // to abort. The only cancel paths were imperative `abort()` or
      // disconnect. Setting trigger=false now explicitly aborts.
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      let signal: AbortSignal | undefined;
      globalThis.fetch = vi.fn().mockImplementation((_url, init: any) => {
        signal = init.signal;
        return new Promise((_, reject) => {
          init.signal.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
        });
      }) as any;
      stubCredentials({ get: vi.fn() });

      el.trigger = true;
      await Promise.resolve();
      expect(el.trigger).toBe(true);
      // Flip to false — ceremony must unwind via AbortSignal.
      el.trigger = false;
      await new Promise((r) => setTimeout(r, 10));
      expect(signal?.aborted).toBe(true);
      expect(el.trigger).toBe(false);
    });

    it("true→true and false→false are both no-ops (no double-fire, no phantom events)", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      // Never resolves — keeps ceremony live for the true→true probe.
      globalThis.fetch = vi.fn().mockImplementation(() => new Promise(() => {})) as any;
      stubCredentials({ get: vi.fn() });

      const triggerEvents: boolean[] = [];
      el.addEventListener("passkey-auth:trigger-changed", (e: any) => triggerEvents.push(e.detail));

      // false→false: no event.
      el.trigger = false;
      expect(triggerEvents).toHaveLength(0);

      // false→true: one event.
      el.trigger = true;
      await Promise.resolve();
      expect(triggerEvents.filter((v) => v === true)).toHaveLength(1);

      // true→true: still one event.
      el.trigger = true;
      expect(triggerEvents.filter((v) => v === true)).toHaveLength(1);

      // Clean up the in-flight ceremony so the next test is not polluted.
      el.abort();
    });
  });

  describe("request headers", () => {
    let fetchMock: ReturnType<typeof vi.fn>;

    const challengeOptions = () => ({
      rp: { id: "example.com", name: "Example" },
      user: { id: encode(new TextEncoder().encode("u-1")), name: "a@x", displayName: "Alice" },
      challenge: encode(new Uint8Array([1, 2, 3])),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    });

    beforeEach(() => {
      fetchMock = vi.fn()
        .mockResolvedValueOnce({ ok: true, json: async () => challengeOptions() })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      globalThis.fetch = fetchMock as any;
      stubCredentials({ create: vi.fn().mockResolvedValue(fakeAttestationCredential()), get: vi.fn() });
    });

    afterEach(() => {
      vi.unstubAllGlobals();
      vi.restoreAllMocks();
      for (const name of ["XSRF-TOKEN", "OTHER-XSRF-TOKEN"]) {
        document.cookie = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
      }
      document.head.innerHTML = "";
    });

    function register(attrs: Record<string, string> = {}): WebAuthn {
      return mkElement({
        mode: "register",
        "challenge-url": "/challenge",
        "verify-url": "/verify",
        "user-id": "u-1", "user-name": "a@x", "user-display-name": "Alice",
        ...attrs,
      });
    }

    /** The headers of the challenge (0) or verify (1) request. */
    function sent(call: 0 | 1): Headers {
      return fetchMock.mock.calls[call][1].headers;
    }

    it("is declared as an input without an attribute", () => {
      const inputs = WebAuthn.wcBindable.inputs!;
      expect(inputs.find((i) => i.name === "requestHeaders")).toEqual({ name: "requestHeaders" });
      expect(WebAuthn.observedAttributes).not.toContain("request-headers");
    });

    it("adds an object to both requests, and keeps content-type for the JSON body", async () => {
      const el = register();
      el.requestHeaders = { "X-CSRFToken": "django", Authorization: "Bearer t", "Content-Type": "text/plain" };
      await el.start();
      for (const call of [0, 1] as const) {
        expect(sent(call).get("x-csrftoken")).toBe("django");
        expect(sent(call).get("authorization")).toBe("Bearer t");
        expect(sent(call).get("content-type")).toBe("application/json");
      }
    });

    it("sends the object as it was when assigned", async () => {
      const el = register();
      const headers: Record<string, string> = { Authorization: "Bearer 1" };
      el.requestHeaders = headers;
      headers.Authorization = "Bearer 2";
      expect(Object.isFrozen(el.requestHeaders)).toBe(true);
      await el.start();
      expect(sent(0).get("authorization")).toBe("Bearer 1");
    });

    it("calls a function for each request, with what it is for", async () => {
      const el = register();
      let token = "first";
      const supply = vi.fn(() => {
        const headers = { "X-Token": token };
        token = "second"; // rotated between the two requests
        return headers;
      });
      el.requestHeaders = supply;
      expect(el.requestHeaders).toBe(supply);
      await el.start();
      expect(supply.mock.calls).toEqual([
        [{ phase: "challenge", mode: "register", url: "/challenge" }],
        [{ phase: "verify", mode: "register", url: "/verify" }],
      ]);
      expect(sent(0).get("x-token")).toBe("first");
      expect(sent(1).get("x-token")).toBe("second");
    });

    it.each([null, undefined])("sends nothing extra when the function gives %s, or when cleared", async (none) => {
      const el = register();
      el.requestHeaders = { "X-Token": "t" };
      el.requestHeaders = null;
      expect(el.requestHeaders).toBeNull();
      await el.start();
      el.requestHeaders = () => none;
      fetchMock
        .mockResolvedValueOnce({ ok: true, json: async () => challengeOptions() })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      await el.start();
      expect([...sent(0).keys()]).toEqual(["content-type"]);
      expect([...fetchMock.mock.calls[2][1].headers.keys()]).toEqual(["content-type"]);
    });

    it.each([
      ["a promise", () => Promise.resolve({ "X-Token": "t" }), "synchronously"],
      ["a string", () => "X-Token: t", "synchronously"],
      ["a value that is not a string", () => ({ "X-Token": 42 }), "must be a string"],
      ["a value that fetch refuses", () => ({ "X-Token": "secret\nvalue" }), "fetch refuses"],
      ["a name that fetch refuses", () => ({ "Bad Name": "secret" }), "fetch refuses"],
    ])("fails the ceremony before any request on %s, without quoting it", async (_name, supply, message) => {
      const el = register();
      el.requestHeaders = supply as any;
      await expect(el.start()).rejects.toThrow(message);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(el.status).toBe("error");
      expect(el.error!.message).not.toMatch(/secret|X-Token: t/);
    });

    it("fails the ceremony with the error a function throws", async () => {
      const el = register();
      el.requestHeaders = () => { throw new Error("no token yet"); };
      await expect(el.start()).rejects.toThrow("no token yet");
      expect(fetchMock).not.toHaveBeenCalled();
      expect(el.error!.message).toBe("no token yet");
    });

    describe("CSRF header", () => {
      beforeEach(() => {
        vi.stubGlobal("origin", location.origin); // Not implemented by happy-dom.
        document.head.innerHTML = '<meta name="csrf-token" content="from-meta">';
      });

      function csrf(call: 0 | 1): { csrf: string | null; xsrf: string | null } {
        return { csrf: sent(call).get("x-csrf-token"), xsrf: sent(call).get("x-xsrf-token") };
      }

      it("comes from the cookie, decoded, on both requests, and never with the meta tag", async () => {
        document.cookie = `XSRF-TOKEN=${encodeURIComponent("a+b/c==")}`;
        await register().start();
        expect(csrf(0)).toEqual({ csrf: null, xsrf: "a+b/c==" });
        expect(csrf(1)).toEqual({ csrf: null, xsrf: "a+b/c==" });
      });

      it("is read for every request, so a token rotated meanwhile is sent", async () => {
        document.cookie = "XSRF-TOKEN=guest";
        const el = register();
        el.addEventListener("passkey-auth:status-changed", (e: any) => {
          if (e.detail === "creating") document.cookie = "XSRF-TOKEN=member";
        });
        await el.start();
        expect(csrf(0).xsrf).toBe("guest");
        expect(csrf(1).xsrf).toBe("member");
      });

      it.each([
        ["there is no cookie", null],
        ["the cookie is empty", "XSRF-TOKEN="],
        ["the cookie cannot be decoded", "XSRF-TOKEN=%E0%A4%A"],
        ["the cookie decodes to a line break", "XSRF-TOKEN=a%0Ab"],
        ["the cookie decodes to text that is not a byte string", "XSRF-TOKEN=%E3%81%82"],
        ["only the end of a cookie name matches", "OTHER-XSRF-TOKEN=other"],
      ])("falls back to the meta tag when %s", async (_name, cookie) => {
        if (cookie !== null) document.cookie = cookie;
        await register().start();
        expect(csrf(0)).toEqual({ csrf: "from-meta", xsrf: null });
      });

      it.each([
        ["there is no meta tag either", ""],
        ["the meta tag is empty", '<meta name="csrf-token" content="">'],
        ["the meta tag holds a value that fetch refuses", '<meta name="csrf-token" content="a&#10;b">'],
      ])("is not sent when %s", async (_name, head) => {
        document.head.innerHTML = head;
        await register().start();
        expect(csrf(0)).toEqual({ csrf: null, xsrf: null });
      });

      it("is never sent to another origin", async () => {
        document.cookie = "XSRF-TOKEN=secret";
        await register({ "challenge-url": "https://rp.test/challenge", "verify-url": "https://rp.test/verify" }).start();
        expect(csrf(0)).toEqual({ csrf: null, xsrf: null });
        expect(csrf(1)).toEqual({ csrf: null, xsrf: null });
      });

      it("is not looked up for an endpoint that is not a URL", async () => {
        const cookie = vi.spyOn(document, "cookie", "get");
        await register({ "challenge-url": "http://[", "verify-url": "http://[" }).start().catch(() => {});
        expect(cookie).not.toHaveBeenCalled();
      });

      it("is not looked up in a sandboxed frame, where reading cookies throws", async () => {
        vi.stubGlobal("origin", "null");
        const cookie = vi.spyOn(document, "cookie", "get").mockImplementation(() => {
          throw new DOMException("sandboxed", "SecurityError");
        });
        await register().start();
        expect(csrf(0)).toEqual({ csrf: null, xsrf: null });
        expect(cookie).not.toHaveBeenCalled();
      });

      it.each(["X-CSRF-TOKEN", "x-xsrf-token"])("is left to the page when requestHeaders has %s", async (name) => {
        document.cookie = "XSRF-TOKEN=from-cookie";
        const el = register();
        el.requestHeaders = { [name]: "chosen" };
        await el.start();
        expect(sent(0).get(name)).toBe("chosen");
        const csrfKeys = [...sent(0).keys()].map((key) => key.toLowerCase()).filter((key) => /csrf|xsrf/.test(key));
        expect(csrfKeys).toEqual([name.toLowerCase()]);
      });
    });

    describe("redirects", () => {
      it("are not followed by either request", async () => {
        await register().start();
        expect(fetchMock.mock.calls.map(([, init]) => init.redirect)).toEqual(["manual", "manual"]);
      });

      it.each([
        [0, "challenge"],
        [1, "verify"],
      ] as const)("fail the ceremony when the %s request is redirected", async (call, phase) => {
        const redirected = { ok: false, status: 0, type: "opaqueredirect", text: async () => "" };
        fetchMock.mockReset();
        if (call === 1) fetchMock.mockResolvedValueOnce({ ok: true, json: async () => challengeOptions() });
        fetchMock.mockResolvedValueOnce(redirected);
        const el = register();
        await expect(el.start()).rejects.toThrow(`${phase} request was redirected; redirects are not followed`);
        expect(el.status).toBe("error");
      });
    });
  });

  describe("abort()", () => {
    it("cancels an in-flight ceremony via AbortSignal", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      // Keep credentials available so the ceremony progresses far enough
      // to call fetch.
      stubCredentials({ get: vi.fn() });

      let capturedSignal: AbortSignal | undefined;
      globalThis.fetch = vi.fn().mockImplementation((_url, init: any) => {
        capturedSignal = init.signal;
        return new Promise((_, reject) => {
          init.signal.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
        });
      }) as any;

      const p = el.start();
      // Give the fetch a microtask to start before aborting.
      await Promise.resolve();
      el.abort();
      await expect(p).rejects.toThrow();
      expect(capturedSignal?.aborted).toBe(true);
    });

    it("disconnectedCallback triggers abort", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      stubCredentials({ get: vi.fn() });
      let signal: AbortSignal | undefined;
      globalThis.fetch = vi.fn().mockImplementation((_url, init: any) => {
        signal = init.signal;
        return new Promise(() => {}); // never resolves
      }) as any;
      el.start().catch(() => {});
      await Promise.resolve();
      el.remove();
      // Decided once the removal is over: it may be half of a move.
      await Promise.resolve();
      expect(signal?.aborted).toBe(true);
    });
  });

  describe("identical-write dedupe on Shell setters (regression — mirrors Core policy)", () => {
    // Regression: the Shell's `_setCredentialId` / `_setUser` / `_setError`
    // previously dispatched unconditionally. Consecutive `start()` calls
    // therefore emitted "" → "" credential-id-changed events, null → null
    // user-changed events, and null → null error events at the reset
    // step — binders saw spurious transitions that the Core had already
    // deduped on its side. Pin that the Shell mirrors the Core's
    // "identical writes do not re-dispatch" policy.

    it("consecutive start() calls on a fresh element do not re-emit identical '' / null state", async () => {
      const el = mkElement({ mode: "authenticate" });  // no challenge-url -> fail fast

      const credIdEvents: any[] = [];
      const userEvents: any[] = [];
      const errorEvents: any[] = [];
      el.addEventListener("passkey-auth:credential-id-changed", (e: any) => credIdEvents.push(e.detail));
      el.addEventListener("passkey-auth:user-changed", (e: any) => userEvents.push(e.detail));
      el.addEventListener("passkey-auth:error", (e: any) => errorEvents.push(e.detail));

      // First start() — fails fast on missing challenge-url. The reset
      // step hits _setError(null) [already null → dedup],
      // _setCredentialId("") [already "" → dedup],
      // _setUser(null) [already null → dedup]. Then _runCeremony throws
      // and _setError(err) fires ONE error event.
      await expect(el.start()).rejects.toThrow(/challenge-url/);
      // Second start() — reset step again. _setError(null) now differs
      // from the prior err → fires once. _setCredentialId("") is still
      // "" → dedup. _setUser(null) still null → dedup. Then fails again
      // and _setError(err2) fires.
      await expect(el.start()).rejects.toThrow(/challenge-url/);

      // credential-id and user must NEVER have dispatched — values
      // never moved away from their initial "" / null, so the dedupe
      // suppresses every write.
      expect(credIdEvents).toEqual([]);
      expect(userEvents).toEqual([]);
      // error fires: err1 from first failure, null reset before second,
      // err2 from second failure. Three total — not six.
      expect(errorEvents).toHaveLength(3);
      expect(errorEvents[0]).toBeInstanceOf(Error);
      expect(errorEvents[1]).toBeNull();
      expect(errorEvents[2]).toBeInstanceOf(Error);
    });
  });

  describe("re-entry serialization", () => {
    it("aborts the prior start() when a new one begins", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      const firstSignal: { signal?: AbortSignal } = {};
      let callCount = 0;

      globalThis.fetch = vi.fn().mockImplementation((_url, init: any) => {
        callCount++;
        if (callCount === 1) {
          firstSignal.signal = init.signal;
          return new Promise((_, reject) => {
            init.signal.addEventListener("abort", () => {
              reject(new DOMException("aborted", "AbortError"));
            });
          });
        }
        // Second attempt: succeed.
        if (callCount === 2) {
          return Promise.resolve({
            ok: true,
            json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
          });
        }
        return Promise.resolve({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      const first = el.start();
      await Promise.resolve();
      const second = el.start(); // must abort `first`
      await expect(first).rejects.toThrow();
      expect(firstSignal.signal?.aborted).toBe(true);
      await expect(second).resolves.toBeUndefined();
      expect(el.status).toBe("completed");
    });

    it("three overlapping start() calls serialize strictly — only the last one completes (regression)", async () => {
      // Regression: the prior "abort + await _currentStart" shape
      // handled two overlapping starts but raced when a THIRD arrived
      // mid-await. After the first settled, the second and third both
      // resumed in microtask order and clobbered each other's
      // `_currentStart` / AbortController assignments, leaving one
      // ceremony orphaned (live fetch, no abort reachable). The
      // generation + chain fix below gives FIFO serialization.
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });

      const signals: AbortSignal[] = [];
      let callCount = 0;
      globalThis.fetch = vi.fn().mockImplementation((_url, init: any) => {
        callCount++;
        signals.push(init.signal);
        // First call blocks and only resolves on abort. Second call
        // is the SUCCESSFUL ceremony's challenge fetch (runs for the
        // surviving third start() — the second start()'s ceremony
        // never kicks off because it was superseded by a newer
        // generation before its chain segment executed).
        if (callCount === 1) {
          return new Promise((_, reject) => {
            init.signal.addEventListener("abort", () => {
              reject(new DOMException("aborted", "AbortError"));
            });
          });
        }
        if (callCount === 2) {
          return Promise.resolve({
            ok: true,
            json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
          });
        }
        return Promise.resolve({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      const first = el.start();
      await Promise.resolve();
      const second = el.start();
      // No `await` between — third arrives while second is still
      // queueing. This is the scenario the generation counter fixes.
      const third = el.start();

      // First must reject (aborted). Second also rejects: the third
      // replaced it before it got to run the ceremony, and a start() that
      // resolved without `completed` would be taken for a sign-in. Third
      // runs the ceremony and completes.
      await expect(first).rejects.toThrow();
      await expect(second).rejects.toMatchObject({ name: "AbortError" });
      await expect(third).resolves.toBeUndefined();
      expect(el.status).toBe("completed");
      // First signal was aborted. The test's key invariant is that
      // the chain did not leave an orphan ceremony live.
      expect(signals[0]?.aborted).toBe(true);
    });
  });

  describe("defaults & lifecycle", () => {
    it("connectedCallback hides the element via display:none", () => {
      const el = mkElement({});
      expect(el.style.display).toBe("none");
    });

    it("connectedCallback preserves a pre-set inline display style", () => {
      // Regression: applications that set `display: contents` (slotted
      // rendering) or `display: block` (debugging) must not have their
      // author-set style clobbered on each connect / mount cycle.
      const el = document.createElement("passkey-auth") as WebAuthn;
      el.style.display = "contents";
      document.body.appendChild(el);
      expect(el.style.display).toBe("contents");
    });

    it("does not redispatch status when already in error", async () => {
      const el = mkElement({ mode: "authenticate" });
      const statuses: string[] = [];
      el.addEventListener("passkey-auth:status-changed", (e: any) => statuses.push(e.detail));
      await expect(el.start()).rejects.toThrow(/challenge-url/);
      await expect(el.start()).rejects.toThrow(/challenge-url/);
      expect(statuses.filter((s) => s === "error")).toHaveLength(1);
    });
  });

  describe("serialization of optional fields", () => {
    it("omits optional attestation fields when the credential does not provide them", async () => {
      const el = mkElement({
        mode: "register",
        "challenge-url": "/challenge",
        "verify-url": "/verify",
        "user-id": "u-1", "user-name": "a@x", "user-display-name": "Alice",
      });
      const fetchMock = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            rp: { id: "example.com", name: "Example" },
            user: { id: encode(new TextEncoder().encode("u-1")), name: "a@x", displayName: "Alice" },
            challenge: encode(new Uint8Array([1, 2, 3])),
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      globalThis.fetch = fetchMock as any;
      stubCredentials({
        create: vi.fn().mockResolvedValue({
          id: "cred-1",
          rawId: new Uint8Array([1, 2, 3]).buffer,
          type: "public-key",
          response: {
            clientDataJSON: new Uint8Array([4]).buffer,
            attestationObject: new Uint8Array([5]).buffer,
          },
          getClientExtensionResults: () => ({}),
        }),
        get: vi.fn(),
      });
      await el.start();
      const verifyBody = JSON.parse(fetchMock.mock.calls[1][1].body);
      expect(verifyBody.credential.response.transports).toBeUndefined();
      expect(verifyBody.credential.authenticatorAttachment).toBeUndefined();
    });

    it("omits optional assertion fields when the credential does not provide them", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c",
        "verify-url": "/v",
      });
      const fetchMock = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) });
      globalThis.fetch = fetchMock as any;
      stubCredentials({
        get: vi.fn().mockResolvedValue({
          id: "cred-1",
          rawId: new Uint8Array([1, 2, 3]).buffer,
          type: "public-key",
          response: {
            clientDataJSON: new Uint8Array([4]).buffer,
            authenticatorData: new Uint8Array([5]).buffer,
            signature: new Uint8Array([6]).buffer,
          },
          getClientExtensionResults: () => ({}),
        }),
        create: vi.fn(),
      });
      await el.start();
      const verifyBody = JSON.parse(fetchMock.mock.calls[1][1].body);
      expect(verifyBody.credential.response.userHandle).toBeUndefined();
      expect(verifyBody.credential.authenticatorAttachment).toBeUndefined();
    });
  });

  describe("user state lifecycle (regression)", () => {
    // Before the fix, Shell only cleared user/credentialId on completion
    // when the verify response carried them, and never cleared user at
    // start(). Two ceremonies in a row could expose a stale user from
    // ceremony A in ceremony B's reactive surface — confusing for any UI
    // bound to `user`. The two tests below pin the corrected lifecycle.

    function mockChallengeAndVerify(verifyBody: any): ReturnType<typeof vi.fn> {
      return vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => verifyBody });
    }

    it("clears user at start() so the prior ceremony's user does not leak", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      // Ceremony 1: server returns a user.
      globalThis.fetch = mockChallengeAndVerify({
        credentialId: "cred-1",
        user: { id: "u-1", name: "alice", displayName: "Alice" },
      }) as any;
      await el.start();
      expect(el.user).toEqual({ id: "u-1", name: "alice", displayName: "Alice" });

      // Ceremony 2 starts: BEFORE any verify response arrives, `user`
      // must already be cleared so observers do not see the prior user
      // attached to the new ceremony's challenging/asserting phases.
      const userEvents: any[] = [];
      el.addEventListener("passkey-auth:user-changed", (e: any) => userEvents.push(e.detail));

      let release: () => void;
      const blocked = new Promise<void>((r) => { release = r; });
      globalThis.fetch = vi.fn().mockImplementation(() => blocked.then(() => ({
        ok: true, json: async () => ({ challenge: encode(new Uint8Array([2])), rpId: "x", allowCredentials: [] }),
      }))) as any;

      const p = el.start();
      // Synchronous start() execution ran past _setUser(null) before the
      // first await — observer sees the clear.
      await Promise.resolve();
      expect(userEvents).toContainEqual(null);
      expect(el.user).toBeNull();
      release!();
      await p.catch(() => {});
    });

    it("sets user to null when the verify response omits a user", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });

      // First ceremony with a user.
      globalThis.fetch = mockChallengeAndVerify({
        credentialId: "cred-1",
        user: { id: "u-1", name: "n", displayName: "U" },
      }) as any;
      await el.start();
      expect(el.user).not.toBeNull();

      // Second ceremony with NO user (resolveUser hook absent server-side).
      globalThis.fetch = mockChallengeAndVerify({ credentialId: "cred-1" }) as any;
      await el.start();
      // Without the fix this stayed at the previous user; now it must be null.
      expect(el.user).toBeNull();
      expect(el.credentialId).toBe("cred-1");
    });
  });

  describe("Cycle 9: AbortController lifecycle & _asError robustness", () => {
    // Round 2 #5 — the AC slot must be cleared on success AND failure
    // alike. Prior to the fix, `_abortController` lingered after a
    // completed ceremony, so a late abort() call would "cancel" an
    // already-settled signal with no effect but no signal either.
    it("clears _abortController after a successful ceremony", async () => {
      const el = mkElement({
        "mode": "register",
        "challenge-url": "/c",
        "verify-url": "/v",
        "user-id": "u-1",
        "user-name": "n",
        "user-display-name": "U",
      });

      stubCredentials({
        create: vi.fn().mockResolvedValue(fakeAttestationCredential()),
        get: vi.fn(),
      });
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        const target = String(url);
        if (target.endsWith("/c")) {
          return Promise.resolve(new Response(JSON.stringify({
            rp: { id: "example.com", name: "Example" },
            user: { id: encode(new TextEncoder().encode("u-1")), name: "n", displayName: "U" },
            challenge: "Y2hhbGxlbmdl",
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            timeout: 60000,
            excludeCredentials: [],
            authenticatorSelection: { userVerification: "preferred" },
            attestation: "none",
          }), { headers: { "content-type": "application/json" } }));
        }
        if (target.endsWith("/v")) {
          return Promise.resolve(new Response(JSON.stringify({ credentialId: "cred-1" }), {
            headers: { "content-type": "application/json" },
          }));
        }
        throw new Error("unexpected " + target);
      }) as any;

      await el.start();
      expect(el.status).toBe("completed");
      // Access private via bracket notation (vitest/TS allows this
      // because private is erased at runtime).
      expect((el as any)._abortController).toBeNull();
    });

    it("clears _abortController after a failed ceremony", async () => {
      const el = mkElement({
        "mode": "register",
        "challenge-url": "/c",
        "verify-url": "/v",
        "user-id": "u-1",
        "user-name": "n",
        "user-display-name": "U",
      });

      globalThis.fetch = vi.fn().mockRejectedValue(new Error("network")) as any;
      await expect(el.start()).rejects.toThrow(/network/);
      expect(el.status).toBe("error");
      expect((el as any)._abortController).toBeNull();
    });

    // Round 2 #8 — `_asError(null)` / `_asError(undefined)` must not
    // produce Error("null") / Error("undefined"). Those are misleading
    // — the reactive `error` surface looks like a genuine failure named
    // "null" / "undefined" instead of signaling "nothing was thrown".
    it("produces a legible Error when something throws null", async () => {
      const el = mkElement({
        "mode": "register",
        "challenge-url": "/c",
        "verify-url": "/v",
        "user-id": "u-1",
        "user-name": "n",
        "user-display-name": "U",
      });
      // Force _fetchChallenge's fetch to throw null. fetch() normally
      // rejects with Error, but user code that wraps fetch can turn a
      // reject-with-nullish into exactly this shape.
      globalThis.fetch = vi.fn().mockImplementation(() => Promise.reject(null)) as any;
      await expect(el.start()).rejects.toBeInstanceOf(Error);
      expect(el.error).not.toBeNull();
      expect(el.error!.message).toBe("unknown error (nothing thrown)");
      // Must NOT stringify to "null".
      expect(el.error!.message).not.toBe("null");
    });

    it("produces a legible Error when something throws undefined", async () => {
      const el = mkElement({
        "mode": "authenticate",
        "challenge-url": "/c",
        "verify-url": "/v",
      });
      globalThis.fetch = vi.fn().mockImplementation(() => Promise.reject(undefined)) as any;
      await expect(el.start()).rejects.toBeInstanceOf(Error);
      expect(el.error!.message).toBe("unknown error (nothing thrown)");
    });
  });

  describe("verify-response shape gate & rawId guard (regression)", () => {
    // Without these tests, a regression that loosens or removes
    // `_validateVerifyResponse` / the rawId null-guard would pass CI
    // even though those guards prevent type-violating values from
    // flowing into the reactive surface (`credentialId: string`,
    // `user: WebAuthnUser | null`) and prevent cryptic codec TypeErrors
    // from out-of-spec authenticator responses.

    it("rejects a verify response whose credentialId is not a string", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: 42 }) }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });
      await expect(el.start()).rejects.toThrow(/missing a string credentialId/);
    });

    it("rejects a verify response whose user is not a {id,name,displayName} object", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }),
        })
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({ credentialId: "cred-1", user: "alice" }),
        }) as any;
      stubCredentials({ get: vi.fn().mockResolvedValue(fakeAssertionCredential()) });
      await expect(el.start()).rejects.toThrow(/user must be \{ id, name, displayName \}/);
    });

    it("throws a labeled error when navigator.credentials.create returns a credential with null rawId", async () => {
      // Out-of-spec authenticator returns rawId: null. Without the guard
      // in `_serializeRegistration`, `encode(null)` would throw a cryptic
      // TypeError from the codec; the labeled error makes the failure
      // debuggable.
      const el = mkElement({
        mode: "register",
        "challenge-url": "/challenge",
        "verify-url": "/verify",
        "user-id": "u-1", "user-name": "a@x", "user-display-name": "Alice",
      });
      globalThis.fetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          rp: { id: "example.com", name: "Example" },
          user: { id: encode(new TextEncoder().encode("u-1")), name: "a@x", displayName: "Alice" },
          challenge: encode(new Uint8Array([1, 2, 3])),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        }),
      }) as any;
      stubCredentials({
        create: vi.fn().mockResolvedValue({
          id: "cred-1",
          rawId: null,
          type: "public-key",
          response: {
            clientDataJSON: new Uint8Array([1]).buffer,
            attestationObject: new Uint8Array([2]).buffer,
          },
          getClientExtensionResults: () => ({}),
        }),
        get: vi.fn(),
      });
      await expect(el.start()).rejects.toThrow(/rawId is missing.*non-spec response/);
    });
  });

  describe("Shell transports filter (regression)", () => {
    // `_filterTransports` drops out-of-spec transport strings before
    // they reach `navigator.credentials.get()`. A drift-buggy server
    // could otherwise ship `["internal", "bogus", "hybrid"]` and trip
    // strict-validation engines.
    it("drops unknown transport strings from allowCredentials before passing to navigator.credentials.get", async () => {
      const el = mkElement({
        mode: "authenticate",
        "challenge-url": "/c", "verify-url": "/v",
      });
      globalThis.fetch = vi.fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            challenge: encode(new Uint8Array([1])),
            rpId: "x",
            allowCredentials: [{
              id: encode(new Uint8Array([9, 8])),
              type: "public-key",
              transports: ["internal", "bogus", "hybrid"],
            }],
          }),
        })
        .mockResolvedValueOnce({ ok: true, json: async () => ({ credentialId: "cred-1" }) }) as any;
      const getMock = vi.fn().mockResolvedValue(fakeAssertionCredential());
      stubCredentials({ get: getMock, create: vi.fn() });
      await el.start();
      const arg = getMock.mock.calls[0][0];
      expect(arg.publicKey.allowCredentials[0].transports).toEqual(["internal", "hybrid"]);
    });
  });

  /** A server for a whole ceremony. `hold` keeps a phase waiting until it is
   *  released or the request is aborted, as a real fetch would be. */
  function serve({ hold }: { hold?: "challenge" | "verify" } = {}) {
    const calls: string[] = [];
    let release = (): void => {};
    globalThis.fetch = vi.fn().mockImplementation((url: string, init: RequestInit) => {
      const phase = url === "/c" ? "challenge" : "verify";
      calls.push(phase);
      const answer = () => ({
        ok: true,
        json: async () => phase === "challenge"
          ? { challenge: encode(new Uint8Array([1])), rpId: "x", allowCredentials: [] }
          : { credentialId: "cred-1", user: null },
      });
      if (init.signal?.aborted) return Promise.reject(new DOMException("aborted", "AbortError"));
      if (phase !== hold) return Promise.resolve(answer());
      return new Promise((resolve, reject) => {
        release = () => resolve(answer());
        init.signal!.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
    }) as any;
    stubCredentials({
      get: vi.fn().mockResolvedValue(fakeAssertionCredential()),
      create: vi.fn().mockResolvedValue(fakeAttestationCredential()),
    });
    return { calls, release: () => release() };
  }
  const signIn = (extra: Record<string, string> = {}) =>
    mkElement({ mode: "authenticate", "challenge-url": "/c", "verify-url": "/v", ...extra });
  const statuses = (el: WebAuthn): string[] => {
    const seen: string[] = [];
    el.addEventListener("passkey-auth:status-changed", (e: any) => seen.push(e.detail));
    return seen;
  };
  const settle = () => new Promise((r) => setTimeout(r, 20));

  describe("a cancel reaches a start() that has not begun", () => {
    it("abort() in the same task", async () => {
      const { calls } = serve();
      const el = signIn();
      const p = el.start();
      el.abort();
      await expect(p).rejects.toMatchObject({ name: "AbortError" });
      expect(calls).toEqual([]);
      expect(el.status).toBe("error");
      expect(el.error?.name).toBe("AbortError");
    });

    it("removal in the same task", async () => {
      serve({ hold: "challenge" });
      const el = signIn();
      const p = el.start();
      el.remove();
      await expect(p).rejects.toMatchObject({ name: "AbortError" });
    });

    it("trigger = false in the same task", async () => {
      const { calls } = serve();
      const el = signIn();
      el.trigger = true;
      el.trigger = false;
      await settle();
      expect(calls).toEqual([]);
      expect(el.status).toBe("error");
    });

    it("abort() while a start() waits for the previous ceremony to unwind", async () => {
      const { calls } = serve({ hold: "challenge" });
      const el = signIn();
      const first = el.start();
      first.catch(() => {});
      await settle();
      const second = el.start();
      el.abort();
      await expect(second).rejects.toMatchObject({ name: "AbortError" });
      expect(calls).toEqual(["challenge"]);
    });

    it("does not reach a start() made after it", async () => {
      serve();
      const el = signIn();
      el.start().catch(() => {});
      el.abort();
      await expect(el.start()).resolves.toBeUndefined();
      expect(el.status).toBe("completed");
      el.remove();
      await expect(el.start()).resolves.toBeUndefined(); // started while detached, on purpose
    });

    it("moving the element does not cancel", async () => {
      const server = serve({ hold: "challenge" });
      const el = signIn();
      const p = el.start();
      await settle();
      const other = document.createElement("div");
      document.body.append(other);
      other.append(el);
      await settle();
      server.release();
      await expect(p).resolves.toBeUndefined();
    });
  });

  describe("trigger stands for the ceremony it started", () => {
    it.each(["completed", "error"])("can be set again from a listener of %s", async (final) => {
      const { calls } = serve();
      const el = signIn();
      if (final === "error") stubCredentials({ get: vi.fn().mockRejectedValue(new DOMException("no", "NotAllowedError")) });
      let again = 0;
      el.addEventListener("passkey-auth:status-changed", (e: any) => {
        if (e.detail !== final || again++) return;
        expect(el.trigger).toBe(false);
        el.trigger = true;
      });
      el.trigger = true;
      await settle();
      expect(calls.filter((c) => c === "challenge")).toHaveLength(2);
      expect(el.trigger).toBe(false);
    });

    it("an older ceremony that unwinds late leaves the new one's flag alone", async () => {
      const server = serve({ hold: "challenge" });
      const el = signIn();
      const flags: boolean[] = [];
      el.addEventListener("passkey-auth:trigger-changed", (e: any) => flags.push(e.detail));
      el.trigger = true;
      await settle();
      el.trigger = false;
      el.trigger = true;
      await settle();
      expect(el.trigger).toBe(true);
      expect(flags).toEqual([true, false, true]);
      // ... so that setting it to false still cancels.
      el.trigger = false;
      server.release();
      await settle();
      expect(el.error?.name).toBe("AbortError");
    });

    it("starts nothing when a listener takes it back at once", async () => {
      const { calls } = serve();
      const el = signIn();
      el.addEventListener("passkey-auth:trigger-changed", (e: any) => { if (e.detail) el.trigger = false; });
      el.trigger = true;
      await settle();
      expect(calls).toEqual([]);
      expect(el.trigger).toBe(false);
    });

    it("goes back when an imperative start() replaced it before it ran", async () => {
      serve();
      const el = signIn();
      el.trigger = true;
      await el.start();
      await settle();
      expect(el.trigger).toBe(false);
      expect(el.status).toBe("completed");
    });
  });

  describe("inputs", () => {
    it.each([undefined, "Authenticate", "login", "authenticate "])(
      "mode %j fails before any request, rather than create a passkey",
      async (mode) => {
        const { calls } = serve();
        const el = mkElement({
          "challenge-url": "/c", "verify-url": "/v",
          "user-id": "u", "user-name": "n", "user-display-name": "d", ...(mode === undefined ? {} : { mode }),
        });
        await expect(el.start()).rejects.toThrow(/mode attribute must be "register" or "authenticate"/);
        expect(calls).toEqual([]);
        expect(el.mode).toBe("");
      },
    );

    it.each([null, undefined])("assigning %s removes the attribute", (value) => {
      const el = mkElement({});
      const props = {
        mode: "mode", challengeUrl: "challenge-url", verifyUrl: "verify-url", userId: "user-id", userName: "user-name",
        userDisplayName: "user-display-name", timeout: "timeout", requestTimeout: "request-timeout",
      } as const;
      for (const [prop, attribute] of Object.entries(props)) {
        (el as any)[prop] = 5;
        expect(el.getAttribute(attribute)).toBe("5");
        (el as any)[prop] = value;
        expect(el.hasAttribute(attribute)).toBe(false);
      }
    });

    it("takes over what was assigned before the element was defined", async () => {
      const { calls } = serve();
      const el = document.createElement("passkey-auth") as WebAuthn;
      const before = {
        mode: "authenticate", challengeUrl: "/c", verifyUrl: "/v",
        requestHeaders: { Authorization: "Bearer t" }, trigger: true,
      };
      // What an assignment to an undefined element leaves behind. `trigger`
      // first: it must still run last.
      for (const [name, value] of Object.entries(before).reverse()) {
        Object.defineProperty(el, name, { value, writable: true, enumerable: true, configurable: true });
      }
      document.body.append(el);
      await settle();
      expect(calls).toEqual(["challenge", "verify"]);
      expect((globalThis.fetch as any).mock.calls[0][1].headers.get("authorization")).toBe("Bearer t");
      expect(Object.keys(before).filter((n) => Object.prototype.hasOwnProperty.call(el, n))).toEqual([]);
      expect(el.status).toBe("completed");
      expect(el.trigger).toBe(false);
    });

    it("accepts a Headers, given or returned, and copies it", async () => {
      serve();
      const el = signIn();
      const headers = new Headers({ "X-Token": "a" });
      el.requestHeaders = headers;
      headers.set("X-Token", "b");
      await el.start();
      el.requestHeaders = () => new Headers({ "X-Token": "c" });
      await el.start();
      expect((globalThis.fetch as any).mock.calls.map((c: any) => c[1].headers.get("x-token"))).toEqual(["a", "a", "c", "c"]);
    });

    it.each([
      ["a Map", new Map([["X-Token", "a"]])],
      ["pairs", [["X-Token", "a"]]],
    ])("refuses %s instead of sending nothing", async (_name, value) => {
      const { calls } = serve();
      const el = signIn();
      el.requestHeaders = value as any;
      await expect(el.start()).rejects.toThrow(/plain object of header values or a Headers/);
      el.requestHeaders = () => value as any;
      await expect(el.start()).rejects.toThrow(/plain object of header values or a Headers/);
      expect(calls).toEqual([]);
    });
  });

  describe("requests to the server", () => {
    it.each(["challenge", "verify"] as const)("gives up on a %s that is not answered", async (hold) => {
      serve({ hold });
      const el = signIn({ "request-timeout": "30" });
      await expect(el.start()).rejects.toMatchObject({
        name: "TimeoutError", message: expect.stringContaining(`${hold} request got no answer within 30 ms`),
      });
      expect(el.status).toBe("error");
    });

    it("reports an abort as an abort, not as a timeout", async () => {
      serve({ hold: "challenge" });
      const el = signIn({ "request-timeout": "30" });
      const p = el.start();
      await Promise.resolve();
      el.abort();
      await expect(p).rejects.toMatchObject({ name: "AbortError" });
    });

    it("does not fire at once for a limit beyond what a timer holds", async () => {
      const server = serve({ hold: "challenge" });
      const el = signIn({ "request-timeout": String(2 ** 31) });
      const p = el.start();
      await settle();
      expect(el.status).toBe("challenging");
      server.release();
      await expect(p).resolves.toBeUndefined();
    });

    it("has a limit of 30 s by default, and for a value that is not one", () => {
      expect(mkElement({}).requestTimeout).toBe(30_000);
      for (const v of ["0", "-1", "30s", "Infinity"]) expect(mkElement({ "request-timeout": v }).requestTimeout).toBe(30_000);
    });

    it("puts the status and the phase on the error, and quotes the body in part", async () => {
      serve();
      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: false, status: 502, statusText: "Bad Gateway", text: async () => "x".repeat(50_000),
      }) as any;
      const el = signIn();
      await expect(el.start()).rejects.toMatchObject({ status: 502, phase: "challenge" });
      expect(el.error!.message.length).toBeLessThan(250);
    });
  });
});
