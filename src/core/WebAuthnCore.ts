import { raiseError } from "../raiseError.js";
import { decode, encode, randomChallenge } from "../codec/base64url.js";
import { KNOWN_TRANSPORTS_SET } from "../transports.js";
import {
  IWcBindable, WebAuthnCoreOptions, WebAuthnStatus, WebAuthnUser,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON, RegistrationResponseJSON,
  AuthenticationResponseJSON, ChallengeSlot, CredentialRecord,
  UserVerificationRequirement, AttestationConveyancePreference,
  ResidentKeyRequirement, IChallengeStore, ICredentialStore, IWebAuthnVerifier,
} from "../types.js";

/** Default challenge byte length. RFC recommends >=16; 32 is the spec floor. */
const DEFAULT_CHALLENGE_BYTES = 32;
/** Default option-blob timeout hint. 60 s matches common authenticator UX. */
const DEFAULT_TIMEOUT_MS = 60_000;
/** Default challenge TTL. Long enough for the user to engage the authenticator,
 *  short enough that stolen challenges do not accumulate. */
const DEFAULT_CHALLENGE_TTL_MS = 5 * 60_000;

/** COSE algorithm identifiers we advertise during registration.
 *  -7  = ES256 (ECDSA w/ SHA-256) — every platform authenticator supports this.
 *  -257 = RS256 (RSA PKCS#1 v1.5 w/ SHA-256) — legacy U2F tokens, Windows Hello. */
const DEFAULT_PUB_KEY_PARAMS: Array<{ type: "public-key"; alg: number }> = [
  { type: "public-key", alg: -7 },
  { type: "public-key", alg: -257 },
];

/**
 * base64url alphabet (no padding). Mirror of the handler's check, used to
 * guard `response.id` at the Core boundary. When the handler is in front
 * of the Core this is a belt-and-suspenders duplicate of
 * `_validateCredentialShape`; when the Core is invoked directly (e.g.
 * tests, in-process bindings, a custom server that bypasses the shipped
 * handler), it prevents a caller from using a raw lookup on an
 * attacker-controlled string to probe the credential store.
 */
const _BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/** WebAuthn L3 §7.1: registration fails for a credential id above this size. */
const MAX_CREDENTIAL_ID_BYTES = 1023;

/**
 * The one answer to an assertion that is refused because of its credential:
 * unknown, somebody else's, or a signature that does not verify. A different
 * wording for any of them would tell a caller who does not hold the key
 * whether a credential id is registered here.
 */
const CREDENTIAL_NOT_RECOGNIZED = "credential not recognized for this session.";

const USER_VERIFICATION = ["required", "preferred", "discouraged"] as const;
const ATTESTATION = ["none", "indirect", "direct", "enterprise"] as const;
const RESIDENT_KEY = ["required", "preferred", "discouraged"] as const;

/**
 * Headless WebAuthn core.
 *
 * Lives server-side. Holds the relying-party identity, a challenge store
 * (single-use nonces bound to a session), a credential store (public keys + sign counters),
 * and a pluggable verifier that does the CBOR/COSE + signature check.
 *
 * Credential material never crosses this Core directly — the browser
 * invokes `navigator.credentials.create()` / `.get()` and the Shell
 * forwards the resulting JSON to `verifyRegistration` / `verifyAuthentication`.
 * This is the WebAuthn counterpart to S3Core's "bytes never cross here":
 * the authenticator signature is anchored to the browser, and the Core
 * only decides whether to trust what the Shell produced.
 *
 * ## Reactive state is single-session
 *
 * **The reactive fields `status`, `credentialId`, `user`, and `error` are
 * designed for single-consumer observation and are NOT safe to share
 * across concurrent sessions.** Because every challenge / verify call
 * writes to the same underlying slots (and dispatches a corresponding
 * CustomEvent on `_target`), two ceremonies interleaving on the same Core
 * instance will see each other's transitions bleed into their observer
 * — e.g. session A's `user` may briefly reflect session B's in-flight
 * registration before A's own verify completes.
 *
 * The shipped `createWebAuthnHandlers` adapter deliberately does NOT
 * read these reactive fields; it takes the value returned by the
 * command and ignores `core.user` / `core.credentialId` entirely. That
 * is the safe usage for a horizontally-scaled deployment: a single
 * Core instance serves every request, but no piece of code downstream
 * observes its reactive surface.
 *
 * When you DO want a reactive Core (e.g. binding the wcBindable
 * properties to a local UI, a remote-proxy debugging surface, an
 * in-process single-user tool) you must give each observer its own
 * Core instance OR funnel all ceremonies for that observer's session
 * through a serialized queue. The simplest production pattern is:
 * stateless handlers for shared deployments, per-user/per-tab Core
 * instances only for single-session tools.
 */
export class WebAuthnCore extends EventTarget {
  static wcBindable: IWcBindable = {
    protocol: "wc-bindable",
    version: 1,
    properties: [
      { name: "status", event: "passkey-auth:status-changed" },
      { name: "credentialId", event: "passkey-auth:credential-id-changed" },
      { name: "user", event: "passkey-auth:user-changed" },
      { name: "error", event: "passkey-auth:error" },
    ],
    commands: [
      { name: "createRegistrationChallenge", async: true },
      { name: "verifyRegistration", async: true },
      { name: "createAuthenticationChallenge", async: true },
      { name: "verifyAuthentication", async: true },
      { name: "reset" },
    ],
  };

  private _target: EventTarget;
  private _rpId: string;
  private _rpName: string;
  private _origin: string | string[];
  private _challengeStore: IChallengeStore;
  private _credentialStore: ICredentialStore;
  private _verifier: IWebAuthnVerifier;
  private _userVerification: UserVerificationRequirement;
  private _attestation: AttestationConveyancePreference;
  private _residentKey: ResidentKeyRequirement;
  private _allowCrossOrigin: boolean;
  private _timeout: number;
  private _challengeBytes: number;
  private _challengeTtlMs: number;

  private _status: WebAuthnStatus = "idle";
  private _credentialId: string = "";
  private _user: WebAuthnUser | null = null;
  private _error: Error | null = null;
  // Tracks the *original* (un-wrapped) Error reference last handed to
  // `_setError`. The reactive `_error` slot holds the `_SerializableError`
  // wrapper, so a naive `this._error === err` compare would always be
  // false (wrapper !== source) and dedupe would never fire — turning the
  // intended "identical writes do not re-dispatch" guard into a silent
  // no-op for every Error path. By caching the source reference we can
  // detect "the same Error is being set twice in a row" before the wrap
  // step and skip the dispatch. The cached reference is reset to `null`
  // when `_setError(null)` runs so the null → Error transition still
  // fires (and the Error → null reset path stays distinct).
  private _lastErrorSource: Error | null = null;

  constructor(options: WebAuthnCoreOptions, target?: EventTarget) {
    super();
    if (!options) raiseError("options is required.");
    // Symmetric type-shape checks with `origin` / `user.*` below — a bare
    // truthy check accepts e.g. `rpId: 123`, which TypeScript would reject
    // but a direct JS caller (or a hand-rolled handler bypassing the typed
    // surface) could pass. The downstream verifier and option-blob
    // serializers all assume strings, so a numeric rpId would silently
    // corrupt the relying-party identifier embedded in clientDataJSON.
    // Reject loudly at construction.
    if (typeof options.rpId !== "string" || options.rpId.length === 0) {
      raiseError("options.rpId must be a non-empty string.");
    }
    if (typeof options.rpName !== "string" || options.rpName.length === 0) {
      raiseError("options.rpName must be a non-empty string.");
    }
    if (!options.origin) raiseError("options.origin is required.");
    // Shape check the origin more tightly. A bare truthy check lets
    // `origin: []` through — which passes schema but causes every verify
    // to silently fail at the verifier's origin-match step ("no origin
    // matched"). Array of empty strings has the same problem. Reject
    // loudly at construction so the failure mode is a thrown Error the
    // operator sees immediately rather than an opaque verify rejection
    // after a real user tries to register.
    {
      const origins = Array.isArray(options.origin) ? options.origin : [options.origin];
      if (origins.length === 0 || origins.some((o) => typeof o !== "string" || o.length === 0)) {
        raiseError("options.origin must be a non-empty string or a non-empty array of strings.");
      }
    }
    _checkRpId(options.rpId);
    for (const o of Array.isArray(options.origin) ? options.origin : [options.origin]) _checkOrigin(o);
    if (!options.challengeStore) raiseError("options.challengeStore is required.");
    if (!options.credentialStore) raiseError("options.credentialStore is required.");
    if (!options.verifier) raiseError("options.verifier is required.");
    this._target = target ?? this;
    this._rpId = options.rpId;
    this._rpName = options.rpName;
    this._origin = options.origin;
    this._challengeStore = options.challengeStore;
    this._credentialStore = options.credentialStore;
    this._verifier = options.verifier;
    // A misspelt value must not fall to the permissive side. The browser treats
    // an unknown string as its default, and verify asks for user verification
    // only when the value is exactly "required", so "Required" would switch the
    // check off without a word.
    this._userVerification = _oneOf("userVerification", options.userVerification ?? "preferred", USER_VERIFICATION);
    this._attestation = _oneOf("attestation", options.attestation ?? "none", ATTESTATION);
    this._residentKey = _oneOf("residentKey", options.residentKey ?? "required", RESIDENT_KEY);
    this._allowCrossOrigin = options.allowCrossOrigin === true;
    this._timeout = options.timeout ?? DEFAULT_TIMEOUT_MS;
    // Validate timeout symmetrically with Shell's `get timeout()`
    // (Number.isFinite && > 0). Without this, a caller bypassing the
    // typed surface could pass `NaN` / negative / `Infinity`, which would
    // flow directly into `navigator.credentials.create()/get()` via the
    // option blob's `timeout` field. The platform's handling of an
    // invalid timeout is implementation-defined (some browsers ignore,
    // others reject the call entirely) — either way the failure mode is
    // opaque to the operator. Fail loudly at construction.
    if (!Number.isFinite(this._timeout) || this._timeout <= 0) {
      raiseError("options.timeout must be a positive finite number (ms).");
    }
    // Reject cryptographically-weak challenge lengths. WebAuthn §13.4.3
    // recommends >=16 random bytes; the default of 32 sits at the spec's
    // recommended floor. Without this guard, a caller could pass
    // `challengeBytes: 1` (or even 0) — `randomChallenge` only checks
    // `len > 0`, so a 1-byte challenge would silently weaken replay
    // protection to a brute-forceable space. Surface the misconfiguration
    // as a thrown Error at construction so the failure mode is loud and
    // immediate rather than a slow-burn security regression in production.
    this._challengeBytes = options.challengeBytes ?? DEFAULT_CHALLENGE_BYTES;
    if (!Number.isInteger(this._challengeBytes) || this._challengeBytes < 16) {
      raiseError("options.challengeBytes must be an integer >= 16 (WebAuthn §13.4.3 recommended floor).");
    }
    this._challengeTtlMs = options.challengeTtlMs ?? DEFAULT_CHALLENGE_TTL_MS;
    // Validate the TTL. The expiry check is `Date.now() - slot.createdAt
    // > this._challengeTtlMs` — with `NaN`, that comparison is always
    // `false`, so a NaN TTL turns the challenge slot into a permanent,
    // never-expiring replay window. `0` or negative would flip the
    // opposite way (every slot is "expired" the instant it's stored,
    // making registration/authentication impossible). Both modes are
    // silent misconfigurations; surface them at construction.
    if (!Number.isFinite(this._challengeTtlMs) || this._challengeTtlMs <= 0) {
      raiseError("options.challengeTtlMs must be a positive finite number (ms).");
    }
  }

  // --- Output state ---

  get status(): WebAuthnStatus { return this._status; }
  get credentialId(): string { return this._credentialId; }
  get user(): WebAuthnUser | null {
    return this._user ? { ...this._user } : null;
  }
  get error(): Error | null { return this._error; }

  // --- Setters / dispatch ---

  private _setStatus(status: WebAuthnStatus): void {
    if (this._status === status) return;
    this._status = status;
    this._target.dispatchEvent(new CustomEvent("passkey-auth:status-changed", {
      detail: status, bubbles: true,
    }));
  }

  private _setCredentialId(id: string): void {
    // Dedupe identical writes so binders do not see spurious
    // credential-id-changed events during the "" → "" reset path or
    // when a re-verify hands back the same credentialId.
    if (this._credentialId === id) return;
    this._credentialId = id;
    this._target.dispatchEvent(new CustomEvent("passkey-auth:credential-id-changed", {
      detail: id, bubbles: true,
    }));
  }

  private _setUser(user: WebAuthnUser | null): void {
    // Reference-compare dedupe — the Core stores the exact WebAuthnUser
    // object the caller passed in, so an identity match is a reliable
    // no-op signal. The null → null path matters: `reset()` calls
    // `_setUser(null)` at idle, and `createAuthenticationChallenge()`
    // calls it again to clear residue; the second call should not emit.
    // Structural comparison would be a behavior change — a caller that
    // deliberately hands in a fresh-but-equal user object still expects
    // the event to fire — so the dedupe is intentionally conservative.
    if (this._user === user) return;
    this._user = user;
    this._target.dispatchEvent(new CustomEvent("passkey-auth:user-changed", {
      detail: user ? { ...user } : null, bubbles: true,
    }));
  }

  private _setError(err: Error | null): void {
    // Same JSON-serializable envelope S3Core uses — downstream binders
    // (including RemoteCoreProxy) can serialize the error onto the wire
    // without losing the message.
    //
    // Policy: do NOT mutate the incoming Error in place. The previous
    // shape attached a `toJSON` property directly onto `err`, which
    // polluted errors the consumer held elsewhere (e.g. the caller's
    // own `reject(err)` chain). Instead, wrap the error in a local
    // subclass that carries `toJSON` natively while proxying `name` /
    // `message` / `stack` from the original. External references to the
    // original Error remain unchanged.
    //
    // Dedupe identical writes (mirrors Shell's `_setError`). Every
    // ceremony entry calls `_setError(null)` to clear residue; without
    // this guard, a fresh Core (already null) emits a spurious
    // null-detail `passkey-auth:error` event on every challenge call.
    // Reference-compare only — a fresh-but-equal Error wrapper still
    // fires (consistent with `_setUser`'s policy).
    //
    // Compare against the cached *source* Error (`_lastErrorSource`),
    // NOT `this._error`. The latter is the `_SerializableError` wrapper
    // produced below, so `this._error === err` would always be false
    // for any non-null Error (wrapper !== source) and dedupe would
    // never fire for the "same Error twice in a row" case.
    if (this._lastErrorSource === err) return;
    this._lastErrorSource = err;
    this._error = err ? _wrapSerializable(err) : null;
    this._target.dispatchEvent(new CustomEvent("passkey-auth:error", {
      detail: this._error, bubbles: true,
    }));
  }

  /**
   * Reset Shell-visible state to idle. Used between ceremonies so a success
   * from the previous attempt does not bleed into the current one's status.
   * Does NOT clear the challenge store — its slots belong to sessions and
   * are managed by put/take directly.
   */
  reset(): void {
    this._setError(null);
    this._setCredentialId("");
    this._setUser(null);
    this._setStatus("idle");
  }

  // --- Commands ---

  /**
   * Issue a challenge + option blob for `navigator.credentials.create()`.
   *
   * Writes the challenge slot BEFORE returning the blob so a racing verify()
   * cannot land between issue and store. `sessionId` is any stable
   * per-browser-session identifier the server supplies (cookie-derived is the
   * common choice) — the Core does not care about its shape, only that
   * verify() presents the same id. Each challenge has a slot of its own, so a
   * second ceremony in the same session does not disturb the first.
   */
  async createRegistrationChallenge(
    sessionId: string,
    user: WebAuthnUser,
    // Accept either a flat list of credential ids OR descriptor objects that
    // include `transports`. The transports hint propagates into the option
    // blob's `excludeCredentials[].transports`, which improves the browser's
    // match UX when the user already has a credential registered (the
    // browser can preselect / steer the matching authenticator instead of
    // listing every option). Keeping `string[]` accepted preserves
    // backward compatibility with existing callers.
    existingCredentialIds: Array<string | { id: string; transports?: string[] }> = [],
  ): Promise<PublicKeyCredentialCreationOptionsJSON> {
    if (!sessionId) raiseError("sessionId is required.");
    if (!user?.id || !user.name || !user.displayName) {
      raiseError("user.id, user.name, and user.displayName are required.");
    }
    // Type-guard each user field. Without this, a caller bypassing the
    // handler (direct Core invocation, in-process binding, custom server)
    // could pass `{ id: 123, name: "alice", displayName: "A" }` — the
    // truthy check above accepts it, `slot.userId = 123` is persisted as a
    // number, and downstream comparisons (`record.userId !== slot.userId`)
    // silently fail because a `getById` lookup returns a string-keyed
    // record while the slot carries a number. Surface as a clean
    // raiseError at the boundary so the failure mode is obvious.
    if (
      typeof user.id !== "string" ||
      typeof user.name !== "string" ||
      typeof user.displayName !== "string"
    ) {
      raiseError("user.id, user.name, and user.displayName must be non-empty strings.");
    }
    // Guard user.id byte length. WebAuthn §5.4.3 caps `user.id` at 64
    // bytes AFTER UTF-8 encoding — authenticators MAY reject longer
    // values, and the browser's `navigator.credentials.create()` throws
    // a hard-to-diagnose TypeError when given an oversized BufferSource.
    // Checking here (before challenge-slot write) surfaces the failure as a
    // clean raiseError instead of a cryptic browser-side TypeError that burns
    // the challenge slot. The shipped handler answers 500: the id comes from
    // the application's `normalizeRegistrationUser`, not from the client.
    {
      const encoded = new TextEncoder().encode(user.id);
      if (encoded.byteLength > 64) {
        raiseError("user.id must be at most 64 bytes when UTF-8 encoded (WebAuthn §5.4.3).");
      }
    }
    // Validate caller-supplied credential ids BEFORE any state mutation
    // — otherwise a single garbage entry burns the error-reset +
    // status-change events and leaves the consumer in `challenging`
    // with a rejected promise. Each id feeds directly into the option
    // blob's `excludeCredentials[].id` that the browser decodes as
    // base64url; a non-base64url value would silently decode into
    // unrelated bytes (the browser tolerates padding-free base64 with
    // loose alphabets on some engines) and the authenticator's
    // exclude-list check would either miss the match or throw.
    // Normalize the Union input to the descriptor shape used in the option
    // blob. Each entry is either a bare base64url id (legacy shape) or an
    // object `{ id, transports? }`; in both cases we validate `id` and
    // filter `transports` to the WebAuthn-defined alphabet (the same set
    // used at credential-store persist time).
    const normalizedExcludes: Array<{ id: string; transports?: string[] }> = [];
    for (const entry of existingCredentialIds) {
      const id = typeof entry === "string" ? entry : entry?.id;
      if (typeof id !== "string" || !_BASE64URL_RE.test(id)) {
        raiseError("existingCredentialIds entries must be non-empty base64url strings or { id, transports? } objects.");
      }
      const transports = typeof entry === "string"
        ? undefined
        : _filterPersistedTransports(entry.transports);
      normalizedExcludes.push(transports ? { id, transports } : { id });
    }
    this._setError(null);
    // Clear residual credentialId from any prior completed ceremony.
    // The reactive `credentialId` slot otherwise shows the previous
    // registration's id through the challenging/verifying phases until
    // `verifyRegistration` overwrites it, which is a misleading
    // observer surface ("we're still on cred-old while a new
    // registration is in flight"). Dedupe in `_setCredentialId` makes
    // the "" → "" case a no-op so nothing fires when there is nothing
    // to clear.
    this._setCredentialId("");
    this._setStatus("challenging");
    try {
      const challenge = randomChallenge(this._challengeBytes);
      await this._challengeStore.put(_slotKey(sessionId, challenge), {
        challenge,
        mode: "register",
        userId: user.id,
        createdAt: Date.now(),
      });
      this._setUser(user);
      return {
        rp: { id: this._rpId, name: this._rpName },
        // user.id is a BufferSource at the WebAuthn API level; the
        // PublicKeyCredentialCreationOptionsJSON serialization encodes it
        // as base64url. The Shell decodes it back into an ArrayBuffer
        // before passing it to navigator.credentials.create(). Sending
        // the raw string here would either fail decoding (e.g. an email
        // address contains characters outside the base64url alphabet) or
        // — worse — silently round-trip into unrelated bytes the
        // authenticator then persists as the credential's user handle.
        user: {
          id: encode(new TextEncoder().encode(user.id)),
          name: user.name,
          displayName: user.displayName,
        },
        challenge,
        pubKeyCredParams: DEFAULT_PUB_KEY_PARAMS,
        timeout: this._promptTimeout(),
        excludeCredentials: normalizedExcludes.map((e) => ({
          id: e.id,
          type: "public-key",
          ...(e.transports ? { transports: e.transports } : {}),
        })),
        authenticatorSelection: {
          userVerification: this._userVerification,
          residentKey: this._residentKey,
          ...(this._residentKey === "required" ? { requireResidentKey: true } : {}),
        },
        attestation: this._attestation,
      };
    } catch (e: unknown) {
      // Normalize to Error so `_failStatus` / the error surface sees a
      // well-typed value even when a third-party store / verifier throws
      // a non-Error (string, plain object, etc.). Preserves identity
      // for real Errors.
      const err = e instanceof Error ? e : new Error(String(e));
      this._failStatus(err);
      throw err;
    }
  }

  /**
   * Verify an `attestation` returned by `navigator.credentials.create()` and
   * persist the new credential on success.
   *
   * The challenge is consumed (take) BEFORE verification — so a failed
   * verification cannot be retried with the same challenge. Any retry must go
   * through a fresh `createRegistrationChallenge`.
   *
   * An error marked `clientVisible: true` refuses the response. Any other
   * error means that the server could not decide, because a store or the
   * verifier failed, and is not the client's doing.
   */
  async verifyRegistration(
    sessionId: string,
    response: RegistrationResponseJSON,
  ): Promise<CredentialRecord> {
    if (!sessionId) raiseError("sessionId is required.");
    if (!response) raiseError("response is required.");
    // Guard at the Core boundary: `response.id` flows into the
    // credential-store duplicate check post-verify. When the shipped
    // handler is in front this is a redundant check (already performed
    // by `_validateCredentialShape`), but the Core is a public surface
    // — direct callers must not be able to feed garbage strings into
    // the store. Reject non-base64url up-front through the same
    // `_failVerify` path that surfaces other protocol-level errors.
    //
    // Mirror the handler's full `_validateCredentialShape` triad here:
    // checking only `response.id` was the lopsided original — `rawId`
    // and `type` slip past, so a direct caller could feed a payload
    // where `id` and `rawId` disagree (a confusion-vector closed by
    // the handler) or where `type` is anything but the spec-defined
    // `"public-key"` literal. Defense-in-depth means both checks fire
    // on every entry path, not just the one with the handler in front.
    if (typeof response.id !== "string" || !_BASE64URL_RE.test(response.id)) {
      this._failVerify("credential.id must be a non-empty base64url string.");
    }
    if (typeof response.rawId !== "string" || !_BASE64URL_RE.test(response.rawId)) {
      this._failVerify("credential.rawId must be a non-empty base64url string.");
    }
    if (response.id !== response.rawId) {
      this._failVerify("credential.id and credential.rawId must be equal (both encode the same credential id bytes).");
    }
    if (response.type !== "public-key") {
      this._failVerify("credential.type must be \"public-key\".");
    }
    this._setError(null);
    this._setStatus("verifying");

    const slot = await this._takeSlot(sessionId, response.response?.clientDataJSON);
    if (slot.mode !== "register") {
      return this._failVerify(`challenge mode mismatch: expected "register", got "${slot.mode}".`);
    }
    if (!slot.userId) {
      return this._failVerify("challenge is missing userId — registration challenges must bind a user.");
    }
    if (Date.now() - slot.createdAt > this._challengeTtlMs) {
      return this._failVerify("challenge expired.");
    }

    const verified = await this._runVerifier(
      () => this._verifier.verifyRegistration({
        response,
        expectedChallenge: slot.challenge,
        expectedOrigin: this._origin,
        expectedRPID: this._rpId,
        requireUserVerification: this._userVerification === "required",
        attestation: this._attestation,
      }),
      "registration could not be verified.",
    );
    if (!_isCounter(verified.counter)) {
      return this._fault(new Error("[@csbc-dev/webauthn] the verifier returned an invalid counter for a registration."));
    }
    // base64url writes 3 bytes as 4 characters.
    if (verified.credentialId.length > Math.ceil(MAX_CREDENTIAL_ID_BYTES * 4 / 3)) {
      return this._failVerify(`credential id is longer than ${MAX_CREDENTIAL_ID_BYTES} bytes.`);
    }

    // Defense in depth against duplicate-credential persistence. The
    // handler's `excludeCredentials` list is a client-side hint — a
    // misbehaving / malicious browser can still hand us a credentialId
    // we already know about. Rejecting here prevents:
    //   (a) silent overwrite of one user's credential by a second user
    //       (the InMemory store keys by credentialId; a re-register
    //       under a different userId would re-home the record),
    //   (b) duplicate registrations under the same user that masquerade
    //       as fresh enrollments and inflate audit logs.
    //
    // Ordering note: by the time we reach this check the challenge has
    // already been `take()`n (consume-once) AND the verifier has
    // cryptographically validated the attestation. Doing the duplicate
    // check earlier would require decoding credential.id from the raw
    // response without trusting the signature — and we deliberately do
    // NOT trust unverified client input enough to key a lookup on it.
    // The trade-off is that a duplicate registration burns the
    // challenge slot; the client must request a fresh challenge to
    // retry. That matches our "consume-once, retry with fresh challenge"
    // invariant throughout the verify path and is the safer default
    // (no partial short-circuits that could be probed for enumeration).
    //
    // We surface this as a Verify failure (not a Core invariant break)
    // so the handler turns it into 400 like every other verify rejection.
    const existing = await this._store(() => this._credentialStore.getById(verified.credentialId));
    if (existing) {
      return this._failVerify(
        existing.userId === slot.userId
          ? "credential is already registered for this user."
          : "credential is already registered to a different user.",
      );
    }
    const record: CredentialRecord = {
      credentialId: verified.credentialId,
      userId: slot.userId,
      publicKey: verified.publicKey,
      counter: verified.counter,
      // Verifier may return transports (when it inspects the attestation) or
      // not (when it only verifies the signature). Fall back to the raw
      // response's transports — those come straight from the authenticator
      // via `getTransports()` and are the authoritative source anyway.
      // Filter at persist time so out-of-spec strings never enter the
      // credential store; the Shell does its own filter at use time, but
      // letting unknown values into the store would leak undocumented
      // strings to any consumer that reads the record (audit logs,
      // admin UIs, future allowCredentials hints).
      transports: _filterPersistedTransports(verified.transports ?? response.response.transports),
      createdAt: Date.now(),
    };
    await this._store(() => this._credentialStore.put(record));
    this._setCredentialId(verified.credentialId);
    this._setStatus("completed");
    return record;
  }

  /**
   * Issue a challenge for `navigator.credentials.get()`.
   *
   * When `userId` is supplied, the server-known credentials for that user
   * are listed into `allowCredentials` so the browser picks the right one.
   * When omitted, `allowCredentials` is empty and the browser presents
   * every platform/roaming passkey it has — the usernameless ("discoverable
   * credential") flow.
   */
  async createAuthenticationChallenge(
    sessionId: string,
    userId?: string,
  ): Promise<PublicKeyCredentialRequestOptionsJSON> {
    if (!sessionId) raiseError("sessionId is required.");
    // Type-guard userId when supplied. Direct Core callers (bypassing the
    // shipped handler) could pass `123` or `{}` — those would flow into
    // `slot.userId` as non-string values and break the downstream
    // `record.userId === slot.userId` equality check at verify time
    // (number !== string for the same logical id), silently turning
    // every authentication attempt for that session into "credential not
    // recognized". Mirror the symmetric defense added to
    // `createRegistrationChallenge` for the user fields.
    if (userId !== undefined && (typeof userId !== "string" || userId.length === 0)) {
      raiseError("userId, when supplied, must be a non-empty string.");
    }
    this._setError(null);
    // Clear the reactive `user` slot from any prior ceremony. The Core
    // exposes `user` through wcBindable, so a consumer binding the Core
    // directly would otherwise see the previous registration's user
    // hanging on through the entire authenticate flow — a misleading
    // reactive value, especially when the Shell-bound consumer no longer
    // sees that staleness because the Shell does its own clearing.
    // The Core does not (and cannot) repopulate `user` after
    // verifyAuthentication: it only knows the userId on the credential
    // record, not the name/displayName, so leaving it null is the
    // honest representation. Application-level identity surfacing is
    // the handler's `resolveUser` hook, not the Core.
    this._setUser(null);
    // Same reasoning for credentialId — a prior ceremony's success
    // should not shadow the in-flight authenticate's state. Dedupe
    // in `_setCredentialId` turns "" → "" into a no-op.
    this._setCredentialId("");
    this._setStatus("challenging");
    try {
      const challenge = randomChallenge(this._challengeBytes);
      await this._challengeStore.put(_slotKey(sessionId, challenge), {
        challenge,
        mode: "authenticate",
        userId,
        createdAt: Date.now(),
      });
      let allowCredentials: Array<{ id: string; type: "public-key"; transports?: string[] }> = [];
      if (userId) {
        const records = await this._credentialStore.listByUser(userId);
        allowCredentials = records.map((r) => ({
          id: r.credentialId, type: "public-key",
          ...(r.transports ? { transports: r.transports } : {}),
        }));
      }
      return {
        challenge,
        timeout: this._promptTimeout(),
        rpId: this._rpId,
        allowCredentials,
        userVerification: this._userVerification,
      };
    } catch (e: unknown) {
      // Normalize to Error so `_failStatus` / the error surface sees a
      // well-typed value even when a third-party store / verifier throws
      // a non-Error (string, plain object, etc.). Preserves identity
      // for real Errors.
      const err = e instanceof Error ? e : new Error(String(e));
      this._failStatus(err);
      throw err;
    }
  }

  /**
   * Verify an `assertion` returned by `navigator.credentials.get()` and
   * bump the credential's sign counter on success. Mirrors
   * `verifyRegistration`'s consume-before-verify semantics.
   *
   * ## Timing side-channel note
   *
   * This implementation does NOT equalize execution time across the
   * early-return rejection paths (bad base64url, missing challenge
   * slot, wrong mode, expired challenge, unknown credential, userId
   * mismatch) and the full-verifier path (which runs signature verify
   * + public-key loading). The delta between "credential not
   * recognized" returning in microseconds and a real verify running
   * for tens of milliseconds is observable over the network and can
   * support credential-id / user enumeration against a sufficiently
   * well-instrumented attacker.
   *
   * Dummy-verify mitigations (running a constant-time decoy signature
   * check on every rejection) carry real cost — an extra ECDSA verify
   * per bad request is a DoS amplifier, and a poorly-chosen dummy
   * credential leaks its own distinguishing timing — so they are
   * intentionally NOT applied here. Deployments that treat
   * credential-id secrecy as a security boundary (rather than the
   * privacy best-effort the WebAuthn spec itself treats it as) should
   * sit this Core behind a rate-limiter that rejects the Nth failed
   * verify per client IP before the timing leak becomes exploitable.
   *
   * The error strings of this method intentionally collapse every reason
   * that depends on the credential (unknown, somebody else's, a signature
   * that does not verify) into the same "credential not recognized for this
   * session." wire message — that closes the message-content side channel
   * even though the timing channel remains. The reason itself is kept as
   * `cause` on the error. Reasons decided before the credential is looked up
   * (a malformed id, no active challenge, a wrong mode, an expired
   * challenge) say nothing about the credential and keep wordings of their
   * own, so that a client can tell a retry from a refusal.
   */
  async verifyAuthentication(
    sessionId: string,
    response: AuthenticationResponseJSON,
  ): Promise<CredentialRecord> {
    if (!sessionId) raiseError("sessionId is required.");
    if (!response) raiseError("response is required.");
    // Same boundary guard as `verifyRegistration`: `response.id` keys the
    // credential-store lookup a few lines down, and a direct Core caller
    // must not be able to probe with arbitrary strings. Redundant with
    // the handler's `_validateCredentialShape` when the shipped server
    // adapter is in the path; mandatory for direct Core usage. Mirror
    // the full triad (id / rawId / id===rawId / type) so the two entry
    // paths converge on identical defense.
    if (typeof response.id !== "string" || !_BASE64URL_RE.test(response.id)) {
      this._failVerify("credential.id must be a non-empty base64url string.");
    }
    if (typeof response.rawId !== "string" || !_BASE64URL_RE.test(response.rawId)) {
      this._failVerify("credential.rawId must be a non-empty base64url string.");
    }
    if (response.id !== response.rawId) {
      this._failVerify("credential.id and credential.rawId must be equal (both encode the same credential id bytes).");
    }
    if (response.type !== "public-key") {
      this._failVerify("credential.type must be \"public-key\".");
    }
    this._setError(null);
    this._setStatus("verifying");

    const slot = await this._takeSlot(sessionId, response.response?.clientDataJSON);
    if (slot.mode !== "authenticate") {
      return this._failVerify(`challenge mode mismatch: expected "authenticate", got "${slot.mode}".`);
    }
    if (Date.now() - slot.createdAt > this._challengeTtlMs) {
      return this._failVerify("challenge expired.");
    }

    const record = await this._store(() => this._credentialStore.getById(response.id));
    if (!record) {
      // Same generic wording as the userId-mismatch branch below — the
      // two conditions must return the same external message so the
      // verify endpoint does not expose a probe oracle ("yes this
      // credentialId exists but belongs to somebody else" vs "this
      // credentialId is unknown"). The distinction is preserved for the
      // operator as `cause`, on the thrown error and on `core.error`.
      return this._failVerify(CREDENTIAL_NOT_RECOGNIZED, new Error(`unknown credential ${response.id}`));
    }
    // If the challenge carried a userId (targeted authentication), the
    // assertion's credential must belong to that user. Without this guard,
    // a compromised session could take a challenge issued for user A and
    // satisfy it with user B's passkey — allowCredentials filtering is
    // a client-side hint, not a server enforcement.
    //
    // Error message: the same generic wording as above. Distinct error
    // strings would let an attacker enumerate which credentialIds belong to a
    // targeted user by probing the verify endpoint — a softer version of the
    // credential-id leak the `resolveAuthenticationUserId` hook closes on the
    // challenge side. The owner is kept in `cause` for the operator's logs,
    // but the wire message stays opaque.
    if (slot.userId && record.userId !== slot.userId) {
      return this._failVerify(
        CREDENTIAL_NOT_RECOGNIZED,
        new Error(`credential ${response.id} belongs to user ${record.userId}; the challenge was issued for ${slot.userId}`),
      );
    }

    // A signature that does not verify gets that wording too: the caller may
    // know a credential id without holding its key, and any other answer would
    // confirm that the id is registered here.
    const verified = await this._runVerifier(
      () => this._verifier.verifyAuthentication({
        response,
        expectedChallenge: slot.challenge,
        expectedOrigin: this._origin,
        expectedRPID: this._rpId,
        credential: record,
        requireUserVerification: this._userVerification === "required",
      }),
      CREDENTIAL_NOT_RECOGNIZED,
    );
    // `undefined <= 5` is false, so a verifier that reports no counter would
    // pass the clone check below, and storing its answer would switch the check
    // off for this credential from then on.
    if (!_isCounter(verified.newCounter)) {
      return this._fault(new Error("[@csbc-dev/webauthn] the verifier returned an invalid newCounter."));
    }
    // WebAuthn §6.1.1: a signCount that did not increase across assertions
    // signals a cloned authenticator. Treat it as a hard failure — a weaker
    // "warn and continue" policy hides the attack.
    //
    // Exception: some authenticators (notably platform passkeys like
    // iCloud / Google Password Manager synced passkeys) never advance
    // the counter and report 0 forever. §6.1.1 explicitly allows
    // "signCount value of 0 indicates that the authenticator does not
    // implement a signature counter". So when the STORED counter is 0
    // we allow `newCounter === 0` (and any positive value, which is
    // also strictly-greater-than and passes naturally). Only when the
    // stored counter is positive does a non-advancing newCounter
    // become the cloned-credential signal.
    if (record.counter !== 0 && verified.newCounter <= record.counter) {
      return this._failVerify("authenticator sign counter did not advance — possible cloned credential.");
    }
    // `false`: since the record was read, another assertion has stored a counter
    // at least as high. A single authenticator cannot do that.
    const advanced = await this._store(() => this._credentialStore.updateCounter(record.credentialId, verified.newCounter));
    if (advanced === false) {
      return this._failVerify("authenticator sign counter did not advance — possible cloned credential.");
    }
    this._setCredentialId(record.credentialId);
    this._setStatus("completed");
    return { ...record, counter: verified.newCounter };
  }

  /** The `timeout` sent to the browser. A prompt that outlives the challenge
   *  would end in "challenge expired" after the user has confirmed. */
  private _promptTimeout(): number {
    return Math.min(this._timeout, this._challengeTtlMs);
  }

  /**
   * Consume the slot of the challenge that this response answers. The challenge
   * is read from the still unverified client data only to find the slot; the
   * verifier then compares it with the slot's own value, under the signature.
   */
  private async _takeSlot(sessionId: string, clientDataJSON: unknown): Promise<ChallengeSlot> {
    const client = _readClientData(clientDataJSON);
    if (!client) {
      return this._failVerify("credential.response.clientDataJSON is not readable client data.");
    }
    const slot = await this._store(() => this._challengeStore.take(_slotKey(sessionId, client.challenge)));
    if (!slot) {
      return this._failVerify("no active challenge for this session.");
    }
    // WebAuthn L3 §7.1 / §7.2: a ceremony in an iframe of another origin is
    // accepted only where the relying party expects one.
    if (client.crossOrigin && !this._allowCrossOrigin) {
      return this._failVerify("ceremonies in a cross-origin iframe are not accepted.");
    }
    return slot;
  }

  /** Run a store operation. Its failure is the server's, so it is not marked
   *  `clientVisible`. */
  private async _store<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch (e: unknown) {
      return this._fault(e);
    }
  }

  /**
   * Run the verifier. What it throws means "not valid" and is kept as `cause`
   * behind `refusal`. An error that carries a numeric `.status` is not a
   * verdict: with it the verifier reports that it could not run, or picks the
   * answer itself.
   */
  private async _runVerifier<T>(operation: () => Promise<T>, refusal: string): Promise<T> {
    try {
      return await operation();
    } catch (e: unknown) {
      if (typeof (e as { status?: unknown } | null | undefined)?.status === "number") return this._fault(e);
      return this._failVerify(refusal, e);
    }
  }

  /** The server could not decide. Normalized to Error so the error surface is
   *  well-typed even when a third-party store or verifier throws a string or a
   *  plain object; the identity of real Errors is preserved. */
  private _fault(e: unknown): never {
    const err = e instanceof Error ? e : new Error(String(e));
    this._failStatus(err);
    throw err;
  }

  private _failVerify(message: string, cause?: unknown): never {
    const err = new Error(`[@csbc-dev/webauthn] ${message}`);
    // What really happened, for the server's own log. It is never sent: the
    // handler relays the message only, and `toJSON` leaves it out.
    if (cause !== undefined) (err as any).cause = cause;
    // Mark this error as "safe to surface verbatim to the client". The
    // verify handler's catch examines this flag to decide whether to
    // relay `e.message` or collapse to a generic fallback — exactly the
    // same pattern `HttpError` uses on the challenge side. The marker is
    // an own-property `clientVisible: true`, checked structurally so
    // applications that throw their own "intended for the user" errors
    // can opt in without importing an internal symbol.
    (err as any).clientVisible = true;
    this._failStatus(err);
    throw err;
  }

  private _failStatus(err: Error): void {
    this._setError(err);
    this._setStatus("error");
  }
}

/**
 * Serializable Error envelope. Extends Error so `instanceof Error` still
 * holds for downstream consumers, and copies `name` / `message` / `stack`
 * from the source so binders see the original identity. The crucial
 * difference from the prior in-place mutation: the source Error is left
 * untouched — only this fresh wrapper carries the `toJSON` hook.
 */
class _SerializableError extends Error {
  constructor(source: Error) {
    super(source.message);
    this.name = source.name;
    // Mirror the source's stack exactly — including "" or undefined.
    // Overwriting (rather than conditionally assigning) is deliberate:
    // `super()` sets a default stack, and if the source intentionally
    // carried a falsy stack (test harnesses sometimes do this to pin
    // serialization) we must not paper over it with our own.
    this.stack = source.stack;
    // Preserve cause when present (Error Cause proposal).
    const cause = (source as any).cause;
    if (cause !== undefined) (this as any).cause = cause;
    // Preserve the `clientVisible` marker that `_failVerify` attaches.
    // The verify handler's catch inspects this flag on the thrown err to
    // decide whether to relay `e.message` verbatim or collapse to a
    // generic fallback. The thrown err is the original (unwrapped) Error
    // today, so the flag survives that path — but any consumer that
    // inspects `core.error` (e.g. a future RemoteCoreProxy relaying the
    // wrapped envelope) must see the same signal, otherwise marked
    // errors would silently downgrade to "generic failure" on the wire.
    // Defense-in-depth: mirror the marker onto the wrapper.
    if ((source as any).clientVisible === true) {
      (this as any).clientVisible = true;
    }
  }
  toJSON(): { name: string; message: string; stack?: string } {
    // `cause` stays out: it holds what a generic wording hides.
    return {
      name: this.name, message: this.message,
      ...(this.stack ? { stack: this.stack } : {}),
    };
  }
}

/** The store key of one challenge. A base64url challenge contains no ":", so the
 *  last segment is always the challenge, whatever the session id holds. */
function _slotKey(sessionId: string, challenge: string): string {
  return `${sessionId}:${challenge}`;
}

/** The two members of the client data that the Core needs, or `null` when this is
 *  not client data. Everything else in it is the verifier's business. */
function _readClientData(clientDataJSON: unknown): { challenge: string; crossOrigin: boolean } | null {
  if (typeof clientDataJSON !== "string") return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(decode(clientDataJSON)));
    if (typeof parsed?.challenge !== "string" || !_BASE64URL_RE.test(parsed.challenge)) return null;
    return { challenge: parsed.challenge, crossOrigin: parsed.crossOrigin === true };
  } catch {
    return null;
  }
}

function _isCounter(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function _oneOf<T extends string>(name: string, value: T, allowed: readonly T[]): T {
  if (!allowed.includes(value)) {
    raiseError(`options.${name} must be one of ${allowed.map((v) => `"${v}"`).join(", ")}.`);
  }
  return value;
}

/** `rpId` is a bare domain. With a scheme, a port or a path every ceremony
 *  fails, in the browser or at verify, far from the mistake. */
function _checkRpId(rpId: string): void {
  if (/[/:?#@\s]/.test(rpId)) {
    raiseError(`options.rpId must be a domain such as "example.com", without scheme, port or path; got "${rpId}".`);
  }
}

/**
 * `origin` is compared, as a string, with what the browser reports, so a
 * trailing slash, a path or an upper-case host refuses every response. Only web
 * origins have a canonical form to check against; others, such as
 * "android:apk-key-hash:…", pass.
 */
function _checkOrigin(origin: string): void {
  let url: URL | null = null;
  try { url = new URL(origin); } catch { /* reported below */ }
  // "localhost:3000" parses, as a URL of the scheme "localhost:".
  if (!url || /^[^:/]+:\d+(?:\/|$)/.test(origin)) {
    return raiseError(`options.origin must include the scheme, as in "https://example.com"; got "${origin}".`);
  }
  if ((url.protocol === "https:" || url.protocol === "http:") && url.origin !== origin) {
    raiseError(`options.origin must be exactly "${url.origin}", as the browser reports it; got "${origin}".`);
  }
}

function _wrapSerializable(err: Error): Error {
  // If the error ALREADY has a toJSON method we trust the producer — do
  // not wrap (preserves, e.g., DOMException identity for the Shell's
  // NotAllowedError path if we ever route it through here).
  if (typeof (err as any).toJSON === "function") return err;
  return new _SerializableError(err);
}

/**
 * Filter `transports` at persist time to the WebAuthn-defined alphabet.
 * Mirrors the Shell's `_filterTransports` in scope: drop anything outside
 * the closed union the spec defines so the credential store never holds
 * out-of-spec strings. Returns `undefined` (omitted field) when the input
 * is missing or filters down to empty — the persisted record's
 * `transports` is optional, and an empty array is semantically the same
 * as "unknown".
 */
function _filterPersistedTransports(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: string[] = [];
  for (const t of raw) {
    if (typeof t === "string" && KNOWN_TRANSPORTS_SET.has(t)) {
      out.push(t);
    }
  }
  return out.length ? out : undefined;
}
