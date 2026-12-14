import { encode, decode } from "../codec/base64url.js";
import { KNOWN_TRANSPORTS_SET } from "../transports.js";
import {
  IWcBindable, WebAuthnMode, WebAuthnStatus, WebAuthnUser, WebAuthnRequestHeaders,
  WebAuthnRequestError, PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON, AuthenticationResponseJSON,
} from "../types.js";

/** Default limit for one request to `challenge-url` or `verify-url`. */
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
/** The largest delay `setTimeout` takes; a larger one fires at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;
/** How much of a response body an error message quotes. */
const BODY_SNIPPET_CHARS = 120;

/**
 * Browser shell for WebAuthn / Passkeys.
 *
 * Anchors the data plane (`navigator.credentials.create()` / `.get()`) to
 * the browser — the authenticator protocol is gated on a user gesture and
 * speaks directly to Touch ID / Windows Hello / a roaming security key, so
 * neither a server-side Core nor a remote proxy could stand in. The Shell
 * orchestrates:
 *
 *   1. POST `challenge-url` to obtain a server-issued challenge + option blob
 *   2. Call `navigator.credentials.create() | .get()` with decoded buffers
 *   3. POST `verify-url` with the serialized credential for Core verification
 *
 * Status flows `idle → challenging → creating|asserting → verifying →
 * completed`. Errors, an abort included, land the Shell in `error` with
 * `error` populated; the next `start()` clears the previous outcome and goes
 * to `challenging`.
 *
 * This is Case C (thick Shell, control/data split) — identical architecture
 * to s3-uploader, with credential material taking the place of blob bytes.
 */
export class WebAuthn extends HTMLElement {
  static wcBindable: IWcBindable = {
    protocol: "wc-bindable",
    version: 1,
    properties: [
      { name: "status", event: "passkey-auth:status-changed" },
      { name: "credentialId", event: "passkey-auth:credential-id-changed" },
      { name: "user", event: "passkey-auth:user-changed" },
      { name: "error", event: "passkey-auth:error" },
      { name: "trigger", event: "passkey-auth:trigger-changed" },
    ],
    inputs: [
      // Case C (server-authoritative): rp-id, user-verification, and
      // attestation are NOT declared here. The option blob returned by
      // the challenge endpoint is the authoritative source for all three
      // — a Shell-side override would let a compromised page downgrade
      // userVerification or force attestation to "none", so we
      // deliberately do not expose those as Shell inputs. Applications
      // that need different values should configure them on the Core
      // (`userVerification`, `attestation` in `WebAuthnCoreOptions`)
      // where they live under server control.
      { name: "mode", attribute: "mode" },
      { name: "challengeUrl", attribute: "challenge-url" },
      { name: "verifyUrl", attribute: "verify-url" },
      { name: "userId", attribute: "user-id" },
      { name: "userName", attribute: "user-name" },
      { name: "userDisplayName", attribute: "user-display-name" },
      { name: "timeout", attribute: "timeout" },
      { name: "requestTimeout", attribute: "request-timeout" },
      // No attribute: it carries credentials (a CSRF token, a bearer
      // token), which must not be serialised into markup.
      { name: "requestHeaders" },
    ],
    commands: [
      { name: "start", async: true },
      { name: "abort" },
    ],
  };

  static get observedAttributes(): string[] {
    // Mirrors `wcBindable.inputs` — see note there about why rp-id /
    // user-verification / attestation are intentionally absent.
    //
    // No `attributeChangedCallback` is implemented by design: this Shell
    // is pull-based — every attribute is read fresh from the DOM via the
    // getters (`get challengeUrl()`, etc.) at the moment the ceremony
    // consumes it. Declaring `observedAttributes` is still useful because
    // it (a) documents which attributes are part of the public input
    // surface, and (b) keeps the wcBindable.inputs / observedAttributes
    // pair in sync for tooling that introspects both lists. If you ever
    // need to react to mid-ceremony attribute changes, add an
    // `attributeChangedCallback` here — but consider whether a fresh
    // `start()` after the change is the safer model first.
    return [
      "mode",
      "challenge-url", "verify-url",
      "user-id", "user-name", "user-display-name",
      "timeout", "request-timeout",
    ];
  }

  private _status: WebAuthnStatus = "idle";
  private _credentialId: string = "";
  private _user: WebAuthnUser | null = null;
  // Typed as `Error | null` rather than `any`. The Shell receives errors
  // from three sources — `navigator.credentials.*` (DOMException), fetch
  // (TypeError / AbortError), and Core verify-failure messages — all of
  // which are `Error` subclasses. The field being `any` was a carry-over
  // that let unrelated values leak into the reactive surface.
  private _error: Error | null = null;
  private _trigger: boolean = false;
  // The start() that `trigger` stands for. Only the end of that ceremony puts
  // the flag back; an older one that unwinds late must not.
  private _triggerGeneration: number = 0;
  private _requestHeaders: WebAuthnRequestHeaders | null = null;

  private _abortController: AbortController | null = null;
  private _currentStart: Promise<void> | null = null;
  // Monotonic generation used to serialize 3+ overlapping start() calls.
  // The 2-start case is handled purely by "abort + await previous," but a
  // third call that arrives while the second is still awaiting the first
  // would race on `_currentStart` — both 2 and 3 would see the same
  // in-flight promise p1, both would await it, and after p1 settles they
  // would resume in microtask order and clobber each other's
  // `_currentStart` / AbortController assignments. Each start() claims a
  // fresh generation and only proceeds once all earlier generations have
  // unwound, so the actual ceremonies run strictly one-at-a-time.
  private _startGeneration: number = 0;
  // abort() reaches every start() up to this generation. A start() begins its
  // ceremony in a microtask, and later still when it waits for the previous one
  // to unwind; until then there is no AbortController to abort.
  private _abortedGeneration: number = 0;
  // The generation of the ceremony that is running.
  private _ceremonyGeneration: number = 0;
  private _startChain: Promise<void> = Promise.resolve();

  // --- Attribute / input mapping ---

  /** Property → attribute. `null` and `undefined` remove the attribute: a
   *  binding whose value is not there yet would otherwise write the text
   *  "undefined", which passes for a user id. */
  private _reflect(attribute: string, value: string | number | null | undefined): void {
    if (value == null) this.removeAttribute(attribute);
    else this.setAttribute(attribute, String(value));
  }

  /** `""` when the attribute is missing or is neither of the two values;
   *  `start()` then fails rather than guess, since guessing "register" would
   *  create a passkey on a sign-in page. */
  get mode(): WebAuthnMode | "" {
    const v = this.getAttribute("mode");
    return v === "authenticate" || v === "register" ? v : "";
  }
  set mode(value: WebAuthnMode | "" | null | undefined) { this._reflect("mode", value); }

  get challengeUrl(): string { return this.getAttribute("challenge-url") || ""; }
  set challengeUrl(value: string | null | undefined) { this._reflect("challenge-url", value); }

  get verifyUrl(): string { return this.getAttribute("verify-url") || ""; }
  set verifyUrl(value: string | null | undefined) { this._reflect("verify-url", value); }

  get userId(): string { return this.getAttribute("user-id") || ""; }
  set userId(value: string | null | undefined) { this._reflect("user-id", value); }

  get userName(): string { return this.getAttribute("user-name") || ""; }
  set userName(value: string | null | undefined) { this._reflect("user-name", value); }

  get userDisplayName(): string { return this.getAttribute("user-display-name") || ""; }
  set userDisplayName(value: string | null | undefined) { this._reflect("user-display-name", value); }

  /** How long the browser waits for the authenticator. The `timeout` in the
   *  server's option blob wins, and `WebAuthnCore` always sends one. */
  get timeout(): number { return this._milliseconds("timeout", 60_000); }
  set timeout(value: number | null | undefined) { this._reflect("timeout", value); }

  /** How long each request to the server may take, its answer included. */
  get requestTimeout(): number { return this._milliseconds("request-timeout", DEFAULT_REQUEST_TIMEOUT_MS); }
  set requestTimeout(value: number | null | undefined) { this._reflect("request-timeout", value); }

  private _milliseconds(attribute: string, fallback: number): number {
    const v = this.getAttribute(attribute);
    const n = v != null ? Number(v) : NaN;
    return Number.isFinite(n) && n > 0 ? n : fallback;
  }

  /**
   * Extra headers for both requests, such as a CSRF token the backend
   * requires or an `Authorization` header. A function is called for each
   * request, so it can read a token that changes (a cookie rotated at
   * login). It must answer synchronously: a promise that never settled
   * would hold the ceremony past `abort()`, and the next `start()` with it.
   * Read when the request is built, like the attributes.
   */
  get requestHeaders(): WebAuthnRequestHeaders | null { return this._requestHeaders; }
  set requestHeaders(value: WebAuthnRequestHeaders | null | undefined) {
    // A copy, so a later change to the caller's object is not sent unseen.
    // Spreading a `Headers` or a `Map` gives `{}`, which would drop the
    // credentials without a word: the first is read properly, anything else
    // that is not a plain record is kept and refused when the request is built.
    this._requestHeaders = typeof value === "function"
      ? value
      : !value ? null
      : _isHeaders(value) ? Object.freeze(Object.fromEntries(_headerEntries(value)))
      : _isIterable(value) ? value
      : Object.freeze({ ...value });
  }

  // --- Output state ---

  get status(): WebAuthnStatus { return this._status; }
  get credentialId(): string { return this._credentialId; }
  get user(): WebAuthnUser | null { return this._user ? { ...this._user } : null; }
  get error(): Error | null { return this._error; }

  get trigger(): boolean { return this._trigger; }
  set trigger(value: boolean) {
    // Same declarative-trigger contract as <s3-uploader>: flipping trigger true
    // kicks off a ceremony and flips it back false on completion.
    //
    // Semantics — edge-triggered, not level-triggered:
    //   false→true  : start() a ceremony. Trigger is flipped back to
    //                 false automatically when that ceremony ends (success,
    //                 failure or abort), just before the final status is
    //                 announced, so a listener of `completed` or `error` can
    //                 set it again. The app does NOT need to reset it.
    //   true→false  : explicit abort(). This allows a framework bound to
    //                 `trigger` to cancel an in-flight ceremony by writing
    //                 `el.trigger = false`. Without this, the only cancel
    //                 paths were the imperative `abort()` and disconnect.
    //   false→false : no-op.
    //   true→true   : no-op. Setting the same value twice never double-
    //                 fires a ceremony or emits a redundant event.
    //
    // The "true→true no-op" is important for declarative frameworks that
    // reflect state back to attributes on every render — a re-render with
    // the same `trigger=true` must not restart a still-running ceremony.
    const v = !!value;
    if (v === this._trigger) return;
    if (v) {
      this._setTrigger(true);
      // A listener of that event may have taken it back already.
      if (!this._trigger) return;
      const run = this.start();
      const generation = this._triggerGeneration = this._startGeneration;
      // The ceremony itself puts the flag back; this is for a start() that
      // never got to run one, because a newer start() replaced it.
      run.catch(() => {}).finally(() => this._releaseTrigger(generation));
    } else {
      // true→false: cancel any in-flight ceremony. _setTrigger also
      // fires the change event so observers see the cancel.
      this.abort();
      this._setTrigger(false);
    }
  }

  /** The ceremony that `trigger` stands for has ended. */
  private _releaseTrigger(generation: number): void {
    if (this._trigger && this._triggerGeneration === generation) this._setTrigger(false);
  }

  // --- Setters / dispatch ---

  private _setStatus(status: WebAuthnStatus): void {
    if (this._status === status) return;
    this._status = status;
    this.dispatchEvent(new CustomEvent("passkey-auth:status-changed", {
      detail: status, bubbles: true,
    }));
  }

  private _setCredentialId(id: string): void {
    // Dedupe identical writes (mirrors the Core's own `_setCredentialId`
    // guard). Consecutive `start()` calls otherwise fire "" → "" events
    // at the reset step that binders see as spurious transitions.
    if (this._credentialId === id) return;
    this._credentialId = id;
    this.dispatchEvent(new CustomEvent("passkey-auth:credential-id-changed", {
      detail: id, bubbles: true,
    }));
  }

  private _setUser(user: WebAuthnUser | null): void {
    // Reference-compare dedupe — same policy as the Core. A caller that
    // deliberately hands in a fresh-but-equal user object still gets
    // the event; only identity-equal writes (notably the null → null
    // reset path on consecutive start() calls) are suppressed.
    if (this._user === user) return;
    this._user = user;
    this.dispatchEvent(new CustomEvent("passkey-auth:user-changed", {
      detail: user ? { ...user } : null, bubbles: true,
    }));
  }

  private _setError(err: Error | null): void {
    // Dedupe identical writes — same pattern as credentialId / user.
    // Prior to this guard, a second start() that succeeded on its first
    // phase would still emit an error=null event at the reset step
    // simply because the previous state was also null.
    if (this._error === err) return;
    this._error = err;
    this.dispatchEvent(new CustomEvent("passkey-auth:error", {
      detail: err, bubbles: true,
    }));
  }

  private _setTrigger(v: boolean): void {
    this._trigger = v;
    this.dispatchEvent(new CustomEvent("passkey-auth:trigger-changed", {
      detail: v, bubbles: true,
    }));
  }

  // --- Commands ---

  /**
   * Run the full WebAuthn ceremony. Re-entry is serialized: a second
   * `start()` while the previous is mid-flight aborts the first and waits
   * for it to unwind before starting fresh. The pending navigator.credentials
   * call is cancelled via its AbortSignal so the browser's UI dismisses.
   *
   * Generation note: when several `start()` calls overlap, only the latest
   * one runs the ceremony. Earlier-but-still-pending segments reject with an
   * `AbortError` once they detect that a newer generation has superseded them
   * — like a ceremony that was already running, and without an event, since
   * the newer one is about to report. A resolved promise therefore always
   * means `completed`: code after `await el.start()` may rely on it.
   */
  async start(): Promise<void> {
    // Serialize overlapping start() calls through a single chain. Each
    // call appends its own "run ceremony" segment to `_startChain`; the
    // chain ensures segments execute strictly in submission order
    // regardless of how many simultaneous callers await. Two-start
    // works under the old "await _currentStart" shape, but a THIRD
    // overlapping call races the second: both resume in microtask
    // order after the first settles and clobber each other's
    // `_currentStart` / AbortController assignments. A generation
    // counter + FIFO chain gives strict serialization.
    //
    // Synchronous side effects (bumping the generation and aborting
    // the currently-live ceremony) happen IMMEDIATELY — not inside the
    // chained segment — so every new start() cancels the in-flight
    // work right away. If we deferred the abort to the chain segment,
    // each segment would sit waiting for the previous one to finish
    // before aborting it: deadlock whenever the previous ceremony is
    // blocked on a never-resolving fetch.
    const gen = ++this._startGeneration;
    if (this._currentStart) this._abortCurrent();

    const run = async (): Promise<void> => {
      // Drain the previous ceremony if it is still live. It was
      // already aborted synchronously above; we just need to wait for
      // it to unwind so reactive state is in a known shape.
      if (this._currentStart) {
        await this._currentStart.catch(() => {});
        this._currentStart = null;
      }
      // A newer start() may have advanced the generation past us
      // during the above await. If so, our work is obsolete — the
      // newer segment is the one that should run the ceremony, and
      // it will also be aborting this one via its own synchronous
      // abort path. Reject rather than double-run.
      if (gen !== this._startGeneration) {
        throw new DOMException("[@csbc-dev/webauthn] superseded by a newer start().", "AbortError");
      }

      // Reset visible state for the new attempt. A prior `completed`
      // would otherwise leak into the current ceremony's early phases.
      // `user` is cleared too: when the next ceremony's verify
      // response omits a user (e.g. an authenticate where the server
      // has no resolveUser hook), not clearing here would surface the
      // *previous* ceremony's user as the current one.
      this._setError(null);
      this._setCredentialId("");
      this._setUser(null);

      this._ceremonyGeneration = gen;
      const promise = this._runCeremony(gen);
      const clear = (): void => {
        if (this._currentStart === promise) this._currentStart = null;
      };
      promise.then(clear, clear);
      this._currentStart = promise;
      return promise;
    };

    // Append this call's segment to the chain. The next start() will
    // see our link as "the previous one" and wait for it. `.catch`
    // absorbs rejections so the chain is not poisoned — each caller
    // still sees its own rejection via `myTurn`.
    const myTurn = this._startChain.then(run, run);
    this._startChain = myTurn.catch(() => {});
    return myTurn;
  }

  /**
   * Cancel the ceremony, whether it is running or a `start()` is still on its
   * way to run one. It ends in `error` with an `AbortError`.
   *
   * During `verifying` this only stops waiting for the answer. The server may
   * have received the response already and store the credential anyway.
   */
  abort(): void {
    this._abortedGeneration = this._startGeneration;
    this._abortCurrent();
  }

  private _abortCurrent(): void {
    if (this._abortController) {
      try { this._abortController.abort(); } catch { /* already aborted */ }
      this._abortController = null;
    }
  }

  // --- Ceremony internals ---

  private async _runCeremony(gen: number): Promise<void> {
    const refuse = (err: Error): never => { this._failStatus(err); throw err; };
    const mode = this.mode;
    if (!mode) {
      return refuse(new Error("[@csbc-dev/webauthn] mode attribute must be \"register\" or \"authenticate\"."));
    }
    if (!this.challengeUrl) {
      return refuse(new Error("[@csbc-dev/webauthn] challenge-url attribute is required."));
    }
    if (!this.verifyUrl) {
      return refuse(new Error("[@csbc-dev/webauthn] verify-url attribute is required."));
    }
    if (typeof navigator === "undefined" || !navigator.credentials) {
      return refuse(new Error("[@csbc-dev/webauthn] navigator.credentials is not available in this environment."));
    }
    // abort() came before there was anything to abort.
    if (gen <= this._abortedGeneration) {
      return refuse(new DOMException("[@csbc-dev/webauthn] aborted before the ceremony began.", "AbortError"));
    }

    const ac = new AbortController();
    this._abortController = ac;

    try {
      this._setStatus("challenging");
      let optionsJSON: PublicKeyCredentialCreationOptionsJSON | PublicKeyCredentialRequestOptionsJSON;
      try {
        optionsJSON = await this._fetchChallenge(mode, ac.signal);
      } catch (e: unknown) {
        // Symmetric normalization: both the reactive `error` surface and
        // the promise reject must hand back the SAME Error instance. The
        // prior shape normalized for `_failStatus` but rethrew the raw
        // `e` — so a consumer that threw a non-Error saw a DIFFERENT
        // value on `el.error` vs. the promise rejection reason. Observers
        // bound to `error` could not correlate with the `.catch` reason.
        const err = _asError(e);
        this._failStatus(err);
        throw err;
      }

      let credential: PublicKeyCredential;
      try {
        this._setStatus(mode === "register" ? "creating" : "asserting");
        credential = mode === "register"
          ? await this._createCredential(optionsJSON as PublicKeyCredentialCreationOptionsJSON, ac.signal)
          : await this._getCredential(optionsJSON as PublicKeyCredentialRequestOptionsJSON, ac.signal);
      } catch (e: unknown) {
        // DOMException "AbortError" / "NotAllowedError" / timeout all land here.
        // NotAllowedError is WebAuthn's catch-all for "user dismissed / UV failed"
        // — do not leak it as a crash, but surface it so the consumer can prompt retry.
        const err = _asError(e);
        this._failStatus(err);
        throw err;
      }

      this._setStatus("verifying");
      let verifyResult: { credentialId: string; user?: WebAuthnUser };
      try {
        verifyResult = await this._postVerify(mode, credential, ac.signal);
      } catch (e: unknown) {
        const err = _asError(e);
        this._failStatus(err);
        throw err;
      }

      this._setCredentialId(verifyResult.credentialId);
      // Set unconditionally — `user` is cleared at start(), so an undefined
      // verify-response user must remain null here rather than carry over a
      // stale value from a prior set in this ceremony's lifetime.
      this._setUser(verifyResult.user ?? null);
      this._releaseTrigger(this._ceremonyGeneration);
      this._setStatus("completed");
    } finally {
      // Clear the AbortController slot on success AND failure alike —
      // without this, a completed ceremony's AC lingers until the next
      // start() explicitly clears it, so a post-completion abort() call
      // would "abort" an already-settled signal with no effect but also
      // no signal that the abort was a no-op. The identity guard
      // (`=== ac`) is load-bearing: a later start() that ran while
      // we were unwinding may have already installed its own fresh AC
      // into the slot (the synchronous abort path in start()), and
      // clobbering that with null would disarm the newer ceremony's
      // cancel channel.
      if (this._abortController === ac) this._abortController = null;
    }
  }

  private async _fetchChallenge(
    mode: WebAuthnMode,
    signal: AbortSignal,
  ): Promise<PublicKeyCredentialCreationOptionsJSON | PublicKeyCredentialRequestOptionsJSON> {
    const body: Record<string, unknown> = { mode };
    if (mode === "register") {
      const id = this.userId, name = this.userName, displayName = this.userDisplayName;
      if (!id || !name || !displayName) {
        // Registration cannot proceed without a user identity. The Core enforces
        // the same invariant, but failing here means we avoid a round-trip and
        // produce a Shell-local error the framework can localize.
        throw new Error("[@csbc-dev/webauthn] user-id, user-name, and user-display-name attributes are required for mode=register.");
      }
      body.user = { id, name, displayName };
    } else if (this.userId) {
      // Optional for authenticate: present for targeted login, omitted for
      // usernameless ("discoverable credential") flow.
      body.userId = this.userId;
    }
    return await this._post("challenge", mode, this.challengeUrl, body, signal);
  }

  /**
   * One request to the server, from the headers to the parsed answer, within
   * `requestTimeout`. Without a limit of its own a server that accepts the
   * connection and never answers would hold the ceremony for good: browsers
   * do not give up on a request by themselves.
   */
  private async _post(
    phase: "challenge" | "verify", mode: WebAuthnMode, url: string,
    body: unknown, signal: AbortSignal,
  ): Promise<any> {
    const limit = Math.min(this.requestTimeout, MAX_TIMER_MS);
    const request = new AbortController();
    const onAbort = (): void => request.abort(signal.reason);
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; request.abort(); }, limit);
    try {
      const res = await fetch(url, {
        method: "POST",
        credentials: "include", // the session cookie must accompany both requests
        headers: this._buildHeaders(phase, mode, url),
        body: JSON.stringify(body),
        redirect: "manual", // see `_refuseRedirect`
        signal: request.signal,
      });
      _refuseRedirect(res, phase);
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        throw _requestError(phase, res.status, text || res.statusText);
      }
      return await _parseJsonOrThrow(res, phase);
    } catch (e: unknown) {
      if (timedOut) {
        throw new DOMException(`[@csbc-dev/webauthn] ${phase} request got no answer within ${limit} ms.`, "TimeoutError");
      }
      throw e;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
    }
  }

  private async _createCredential(
    optionsJSON: PublicKeyCredentialCreationOptionsJSON,
    signal: AbortSignal,
  ): Promise<PublicKeyCredential> {
    const publicKey: PublicKeyCredentialCreationOptions = {
      rp: optionsJSON.rp,
      user: {
        id: decode(optionsJSON.user.id),
        name: optionsJSON.user.name,
        displayName: optionsJSON.user.displayName,
      },
      challenge: decode(optionsJSON.challenge),
      pubKeyCredParams: optionsJSON.pubKeyCredParams,
      timeout: optionsJSON.timeout ?? this.timeout,
      excludeCredentials: (optionsJSON.excludeCredentials ?? []).map((c) => _descriptor(c)),
      authenticatorSelection: optionsJSON.authenticatorSelection,
      attestation: optionsJSON.attestation,
    };
    const cred = await navigator.credentials.create({ publicKey, signal });
    if (!cred) throw new Error("[@csbc-dev/webauthn] navigator.credentials.create() returned null.");
    return cred as PublicKeyCredential;
  }

  private async _getCredential(
    optionsJSON: PublicKeyCredentialRequestOptionsJSON,
    signal: AbortSignal,
  ): Promise<PublicKeyCredential> {
    const publicKey: PublicKeyCredentialRequestOptions = {
      challenge: decode(optionsJSON.challenge),
      timeout: optionsJSON.timeout ?? this.timeout,
      rpId: optionsJSON.rpId,
      allowCredentials: (optionsJSON.allowCredentials ?? []).map((c) => _descriptor(c)),
      userVerification: optionsJSON.userVerification,
    };
    const cred = await navigator.credentials.get({ publicKey, signal });
    if (!cred) throw new Error("[@csbc-dev/webauthn] navigator.credentials.get() returned null.");
    return cred as PublicKeyCredential;
  }

  private async _postVerify(
    mode: WebAuthnMode,
    credential: PublicKeyCredential,
    signal: AbortSignal,
  ): Promise<{ credentialId: string; user?: WebAuthnUser }> {
    const serialized = mode === "register"
      ? _serializeRegistration(credential)
      : _serializeAuthentication(credential);
    const parsed = await this._post("verify", mode, this.verifyUrl, { mode, credential: serialized }, signal);
    // The verify response is server-supplied JSON — a compromised /
    // mis-configured server could ship a payload with the wrong shape
    // (e.g. credentialId as a number, user as a string). Without this
    // shape check, those values would flow straight into the reactive
    // setters (`_setCredentialId`, `_setUser`) and corrupt the typed
    // surface (`credentialId: string`, `user: WebAuthnUser | null`)
    // observers rely on.
    _validateVerifyResponse(parsed);
    return parsed;
  }

  /**
   * The headers of one request: the page's `requestHeaders`, then the CSRF
   * header, then `content-type`, which the JSON body decides. A header value
   * is never quoted in an error: it may be a credential, and `error` is a
   * bindable output.
   */
  private _buildHeaders(phase: "challenge" | "verify", mode: WebAuthnMode, url: string): Headers {
    const headers = new Headers();
    const supplied = this._requestHeaders;
    const extra: unknown = typeof supplied === "function" ? supplied({ phase, mode, url }) : supplied;
    if (extra != null) {
      const entries = _isHeaders(extra) ? _headerEntries(extra) : null;
      if (
        !entries &&
        (typeof extra !== "object" || _isIterable(extra) || typeof (extra as { then?: unknown }).then === "function")
      ) {
        throw new Error("[@csbc-dev/webauthn] requestHeaders must give a plain object of header values or a Headers, synchronously.");
      }
      for (const [name, value] of entries ?? Object.entries(extra)) {
        if (typeof value !== "string") {
          throw new Error("[@csbc-dev/webauthn] every value in requestHeaders must be a string.");
        }
        // Checked here rather than left to `Headers`, whose message may
        // quote the value, and which not every runtime checks.
        if (!_HEADER_NAME.test(name) || !_isHeaderValue(value)) {
          throw new Error("[@csbc-dev/webauthn] requestHeaders holds a header that fetch refuses.");
        }
        headers.set(name, value);
      }
    }
    // One CSRF header only, and none when the page chose its own: Laravel
    // reads X-CSRF-TOKEN first, so a stale meta tag would defeat a fresh
    // cookie.
    if (!headers.has("X-CSRF-TOKEN") && !headers.has("X-XSRF-TOKEN")) {
      const csrf = _readCsrfHeader(url);
      if (csrf) headers.set(csrf[0], csrf[1]);
    }
    headers.set("content-type", "application/json");
    return headers;
  }

  private _failStatus(err: Error): void {
    this._releaseTrigger(this._ceremonyGeneration);
    this._setError(err);
    this._setStatus("error");
  }

  // --- Lifecycle ---

  connectedCallback(): void {
    this._upgradeProperties();
    // Hide the element by default — it has no visible UI, only reactive
    // state + commands. Guard against overwriting an application-supplied
    // inline style: an app that sets `display: contents` (to let slotted
    // content render) or `display: block` (for debugging) should not have
    // that overwritten on every connect. The prior unconditional
    // `this.style.display = "none"` also clobbered the author's style on
    // each move across the tree (Shadow DOM portals, React StrictMode
    // double-mount, etc).
    if (!this.style.display) {
      this.style.display = "none";
    }
  }

  /**
   * Take over what was assigned before the element was defined. Such an
   * assignment creates an own property of the plain element, which hides the
   * accessor for good: `requestHeaders` was never sent and `trigger` never
   * started anything, without an error. `trigger` comes last, so that the
   * ceremony it starts sees the rest.
   */
  private _upgradeProperties(): void {
    for (const name of [...WebAuthn.wcBindable.inputs!.map((i) => i.name), "trigger"]) {
      if (!Object.prototype.hasOwnProperty.call(this, name)) continue;
      const self = this as unknown as Record<string, unknown>;
      const value = self[name];
      delete self[name];
      self[name] = value;
    }
  }

  disconnectedCallback(): void {
    // Moving an element removes and inserts it in one go. Ask again once the
    // move is over, so that a portal or a re-ordered list does not dismiss the
    // authenticator prompt. A start() made after the removal is not meant.
    const generation = this._startGeneration;
    queueMicrotask(() => {
      if (this.isConnected) return;
      this._abortedGeneration = Math.max(this._abortedGeneration, generation);
      if (this._ceremonyGeneration <= generation) this._abortCurrent();
    });
  }
}

function _serializeRegistration(cred: PublicKeyCredential): RegistrationResponseJSON {
  // Guard against out-of-spec authenticators that hand back a null /
  // undefined rawId — `encode(null)` would throw a cryptic TypeError
  // deep inside the codec; surface a labeled error instead so the
  // failure is debuggable.
  if (cred.rawId == null) {
    throw new Error("[@csbc-dev/webauthn] credential.rawId is missing — authenticator returned a non-spec response.");
  }
  const response = cred.response as AuthenticatorAttestationResponse;
  // Same spirit as the rawId guard: a non-spec authenticator that
  // omits `clientDataJSON` / `attestationObject` would (with `encode`'s
  // new input-type guard) throw a low-level "expects an ArrayBuffer or
  // Uint8Array" TypeError. Label these explicitly so the failure mode
  // matches the rawId case: callers see "authenticator returned a
  // non-spec response" rather than a codec-level message.
  if (response.clientDataJSON == null) {
    throw new Error("[@csbc-dev/webauthn] credential.response.clientDataJSON is missing — authenticator returned a non-spec response.");
  }
  if (response.attestationObject == null) {
    throw new Error("[@csbc-dev/webauthn] credential.response.attestationObject is missing — authenticator returned a non-spec response.");
  }
  const transports = typeof (response as any).getTransports === "function"
    ? ((response as any).getTransports() as string[])
    : undefined;
  // Symmetric with the `getTransports` guard above: not every
  // PublicKeyCredential implementation (older engines, mocks, polyfills)
  // exposes `getClientExtensionResults`. The prior unconditional call
  // would throw `TypeError: cred.getClientExtensionResults is not a
  // function` deep in the Shell, masking the real ceremony state. Fall
  // back to `{}` so the wire shape stays valid.
  const clientExtensionResults = typeof cred.getClientExtensionResults === "function"
    ? (cred.getClientExtensionResults() as Record<string, unknown>)
    : {};
  return {
    id: cred.id,
    rawId: encode(cred.rawId),
    type: "public-key",
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      attestationObject: encode(response.attestationObject),
      ...(transports ? { transports } : {}),
    },
    clientExtensionResults,
    ...(cred.authenticatorAttachment
      ? { authenticatorAttachment: cred.authenticatorAttachment as "platform" | "cross-platform" }
      : {}),
  };
}

/**
 * The CSRF header for `url`, read again for every request so a token that a
 * login rotated is picked up. A CSRF token is a secret of this origin, so it
 * goes only to an endpoint of the same origin. The `XSRF-TOKEN` cookie
 * (Laravel; percent-encoded) comes first: the meta tag of a page that stays
 * open across a login holds the old token. Without it, the
 * `<meta name="csrf-token">` of Laravel and Rails.
 */
function _readCsrfHeader(url: string): readonly ["X-XSRF-TOKEN" | "X-CSRF-TOKEN", string] | null {
  let target: URL;
  try {
    target = new URL(url, document.baseURI);
  } catch {
    return null; // fetch reports the URL itself.
  }
  // `self.origin`, not `location.origin`: only the former is opaque ("null")
  // in a sandboxed frame, where reading `document.cookie` throws.
  if (target.origin !== self.origin) return null;
  const cookie = _readXsrfCookie();
  if (cookie) return ["X-XSRF-TOKEN", cookie];
  const meta = document.querySelector('meta[name="csrf-token"]')?.getAttribute("content");
  return meta && _isHeaderValue(meta) ? ["X-CSRF-TOKEN", meta] : null;
}

function _readXsrfCookie(): string | null {
  const match = /(?:^|; )XSRF-TOKEN=([^;]*)/.exec(document.cookie);
  if (!match) return null;
  let value: string;
  try {
    value = decodeURIComponent(match[1]);
  } catch {
    return null; // Not percent-encoded, so not written by Laravel.
  }
  return _isHeaderValue(value) ? value : null;
}

/** An HTTP token (RFC 9110 §5.6.2), which is what `Headers` accepts as a name. */
const _HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * Whether `Headers` accepts the value: a byte string without NUL, CR or LF.
 * Laravel and Rails write ASCII tokens; anything else is not theirs.
 */
function _isHeaderValue(value: string): boolean {
  return /^[\t\x20-\x7E\x80-\xFF]*$/.test(value);
}

function _isHeaders(value: unknown): value is Headers {
  return typeof Headers !== "undefined" && value instanceof Headers;
}

function _headerEntries(headers: Headers): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  headers.forEach((value, name) => { out.push([name, value]); });
  return out;
}

function _isIterable(value: unknown): boolean {
  return typeof (value as { [Symbol.iterator]?: unknown } | null | undefined)?.[Symbol.iterator] === "function";
}

function _snippet(text: string): string {
  return text.length > BODY_SNIPPET_CHARS ? `${text.slice(0, BODY_SNIPPET_CHARS)}…` : text;
}

/** An answer outside 2xx. `status` and `phase` are for code, the message for a
 *  log; the body is quoted in part, since a proxy may answer with a whole page. */
function _requestError(phase: "challenge" | "verify", status: number, text: string): WebAuthnRequestError {
  return Object.assign(
    new Error(`[@csbc-dev/webauthn] ${phase} request failed (${status}): ${_snippet(text)}`),
    { phase, status },
  );
}

/**
 * Redirects are not followed. A redirect would carry the request's headers,
 * the CSRF token and the page's `requestHeaders` included, to a URL that was
 * not checked: the CSRF token is sent only to this origin, and an endpoint
 * that redirects elsewhere would defeat that. Browsers drop `Authorization`
 * on such a redirect, but not other headers. With `redirect: "manual"` the
 * response is opaque, so the failure is named here rather than reported as
 * status 0.
 */
function _refuseRedirect(res: Response, phase: "challenge" | "verify"): void {
  if (res.type === "opaqueredirect") {
    throw new Error(
      `[@csbc-dev/webauthn] ${phase} request was redirected; redirects are not followed. ` +
      `Point ${phase}-url at the endpoint itself.`
    );
  }
}

/**
 * Parse a `Response` body as JSON, but first confirm the server
 * declared it as JSON. A proxy serving an HTML error page, a CDN cache
 * hit on `text/plain`, or a mis-configured middleware that strips the
 * body can all produce `res.ok === true` with a non-JSON payload. The
 * prior `return await res.json()` would then throw a cryptic SyntaxError
 * ("Unexpected token < in JSON at position 0") that gave no hint about
 * WHICH endpoint served the bad content-type. Wrap both concerns into
 * a single diagnostic.
 */
async function _parseJsonOrThrow(res: Response, phase: "challenge" | "verify"): Promise<any> {
  // Check Content-Type when the Response-like object actually exposes
  // `headers` (real Response instances always do, and the real handlers
  // set it). Test mocks that pass only `{ ok, json }` skip this branch
  // and rely on `res.json()` alone — that matches the old behavior and
  // keeps the Shell testable without forcing every consumer to mock a
  // full Headers object.
  const headers = (res as Response).headers;
  if (headers && typeof headers.get === "function") {
    const ct = headers.get("content-type") || "";
    if (!ct.toLowerCase().includes("application/json")) {
      const body = typeof res.text === "function"
        ? await res.text().catch(() => "")
        : "";
      const snippet = body ? `: ${_snippet(body)}` : "";
      throw new Error(
        `[@csbc-dev/webauthn] ${phase} response was not application/json ` +
        `(content-type: ${ct || "<missing>"}) — check the server is returning JSON${snippet}`
      );
    }
  }
  try {
    return await res.json();
  } catch (e) {
    // Content-Type claimed JSON but the body failed to parse — surface
    // a more actionable message than the engine's default.
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(
      `[@csbc-dev/webauthn] ${phase} response could not be parsed as JSON: ${msg}`
    );
  }
}

/**
 * Filter raw transports against the WebAuthn-defined closed union (the
 * single source of truth lives in `src/transports.ts` so the Shell and
 * Core cannot drift). The server-issued option blob types its transports
 * field as `string[]` (because JSON), and prior code handed that
 * straight to `navigator.credentials.*` through a blunt
 * `as AuthenticatorTransport[]` cast. The browser *usually* ignores
 * unrecognized transport strings, but some engines throw on strict
 * validation, and a compromised or drift-buggy server could ship values
 * that trigger a crash instead of a clean retry. Filter — values outside
 * the set are silently dropped rather than passed through unchecked.
 *
 * Shell-side narrowing: `KNOWN_TRANSPORTS` includes WebAuthn Level 3
 * additions (e.g. `"smart-card"`) so the Core can persist credentials
 * coming from Level 3-capable browsers without dropping data. The Shell,
 * however, hands the result to `navigator.credentials.*` and must only
 * pass values that the *running* engine's `AuthenticatorTransport` union
 * accepts — TS 5.x's bundled `lib.dom.d.ts` still types
 * `AuthenticatorTransport` as the Level 2 five-element set, and the
 * "strict-validation engines that throw" case above applies to Level 3
 * strings on Level 2-only browsers as well. Keep an explicit Level 2
 * sub-set here so the Shell stays conservative even if a server ships
 * Level 3 transports to a Level 2 client. When TS lib.dom catches up,
 * this list can be deleted in favor of `KNOWN_TRANSPORTS_SET` alone.
 */
const _SHELL_TRANSPORTS_LIB_DOM: ReadonlySet<string> = new Set<string>([
  "usb", "nfc", "ble", "internal", "hybrid",
]);

function _filterTransports(raw: unknown): AuthenticatorTransport[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: AuthenticatorTransport[] = [];
  for (const t of raw) {
    if (
      typeof t === "string" &&
      KNOWN_TRANSPORTS_SET.has(t) &&
      _SHELL_TRANSPORTS_LIB_DOM.has(t)
    ) {
      out.push(t as AuthenticatorTransport);
    }
  }
  return out.length ? out : undefined;
}

/**
 * Build a `PublicKeyCredentialDescriptor` from a server-issued option
 * blob entry. The WebAuthn spec only defines `type: "public-key"` — a
 * server shipping any other value is either drift or compromised, and
 * we fail loudly instead of letting it reach the browser where the
 * error surface is opaque.
 */
function _descriptor(c: { id: string; type: string; transports?: string[] }): PublicKeyCredentialDescriptor {
  if (c.type !== "public-key") {
    throw new Error(
      `[@csbc-dev/webauthn] credential descriptor has unsupported type "${c.type}" — ` +
      "only \"public-key\" is defined by the WebAuthn spec."
    );
  }
  const transports = _filterTransports(c.transports);
  return {
    id: decode(c.id),
    type: "public-key",
    ...(transports ? { transports } : {}),
  };
}

/**
 * Minimal runtime check for the verify endpoint's JSON body.
 *
 * The TypeScript signature on `_postVerify` is a compile-time fiction once
 * the response leaves the server — by the time it reaches `_setCredentialId`
 * / `_setUser` we have lost the type guarantees. A drift-buggy or
 * compromised server that returns `{ credentialId: 42 }` or
 * `{ user: "alice" }` would otherwise pollute the reactive surface with
 * values that violate `credentialId: string` / `user: WebAuthnUser | null`.
 *
 * This is a thin shape gate, not an exhaustive validator: we check the
 * keys we actually feed into setters and let any extra fields through.
 */
function _validateVerifyResponse(
  v: unknown,
): asserts v is { credentialId: string; user?: WebAuthnUser } {
  if (!v || typeof v !== "object") {
    throw new Error("[@csbc-dev/webauthn] verify response must be a JSON object.");
  }
  const r = v as Record<string, unknown>;
  if (typeof r.credentialId !== "string" || r.credentialId.length === 0) {
    throw new Error("[@csbc-dev/webauthn] verify response is missing a string credentialId.");
  }
  if (r.user !== undefined && r.user !== null) {
    const u = r.user as Record<string, unknown>;
    if (
      typeof u !== "object" ||
      typeof u.id !== "string" ||
      typeof u.name !== "string" ||
      typeof u.displayName !== "string"
    ) {
      throw new Error("[@csbc-dev/webauthn] verify response user must be { id, name, displayName } strings or omitted.");
    }
  }
}

/**
 * Normalize an arbitrary caught value into an Error.
 *
 * Rethrown DOM primitives and most runtime failures are already Error
 * subclasses, but user code that uses `throw "oops"` or similar still
 * reaches our catch blocks. Coercing to Error keeps the reactive
 * `error` surface strongly typed (`Error | null`) without forcing the
 * ceremony's rethrow to change shape — we `throw e` (the original
 * value) from the catch block so the caller sees what they expect,
 * while `_error` observers see a well-typed Error wrapper.
 */
function _asError(e: unknown): Error {
  if (e instanceof Error) return e;
  // `null` / `undefined` — code occasionally surfaces these when a
  // promise rejects without a reason (e.g. `Promise.reject()`) or a
  // framework abort path deliberately throws nullish. Checking FIRST
  // (before the string / JSON.stringify branches) matters: `String(null)`
  // yields the literal string `"null"`, and `JSON.stringify(undefined)`
  // yields `undefined` which `new Error(undefined)` turns into an empty
  // message. Both are misleading — the reactive `error` surface shows
  // a non-null Error the observer cannot distinguish from a real
  // "null"-named failure. An explicit "(nothing thrown)" diagnostic
  // makes the root cause legible.
  if (e == null) {
    return new Error("unknown error (nothing thrown)");
  }
  const msg = typeof e === "string"
    ? e
    : (() => {
      try { return JSON.stringify(e); } catch { return String(e); }
    })();
  return new Error(msg || "unknown error");
}

function _serializeAuthentication(cred: PublicKeyCredential): AuthenticationResponseJSON {
  // Same null-rawId guard as `_serializeRegistration` — surface a
  // labeled error rather than letting `encode(null)` throw a cryptic
  // TypeError from the codec.
  if (cred.rawId == null) {
    throw new Error("[@csbc-dev/webauthn] credential.rawId is missing — authenticator returned a non-spec response.");
  }
  const response = cred.response as AuthenticatorAssertionResponse;
  // Mirror `_serializeRegistration`'s response-field guards. Missing
  // `clientDataJSON` / `authenticatorData` / `signature` would otherwise
  // surface as a codec TypeError ("encode expects an ArrayBuffer …")
  // far from the real cause — the authenticator omitting a mandatory
  // assertion field.
  if (response.clientDataJSON == null) {
    throw new Error("[@csbc-dev/webauthn] credential.response.clientDataJSON is missing — authenticator returned a non-spec response.");
  }
  if (response.authenticatorData == null) {
    throw new Error("[@csbc-dev/webauthn] credential.response.authenticatorData is missing — authenticator returned a non-spec response.");
  }
  if (response.signature == null) {
    throw new Error("[@csbc-dev/webauthn] credential.response.signature is missing — authenticator returned a non-spec response.");
  }
  // Same defensive guard as `_serializeRegistration` — older engines,
  // mocks, and stripped polyfills can omit `getClientExtensionResults`.
  const clientExtensionResults = typeof cred.getClientExtensionResults === "function"
    ? (cred.getClientExtensionResults() as Record<string, unknown>)
    : {};
  return {
    id: cred.id,
    rawId: encode(cred.rawId),
    type: "public-key",
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      authenticatorData: encode(response.authenticatorData),
      signature: encode(response.signature),
      ...(response.userHandle ? { userHandle: encode(response.userHandle) } : {}),
    },
    clientExtensionResults,
    ...(cred.authenticatorAttachment
      ? { authenticatorAttachment: cred.authenticatorAttachment as "platform" | "cross-platform" }
      : {}),
  };
}
