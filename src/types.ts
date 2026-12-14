export interface ITagNames {
  readonly webauthn: string;
}

export interface IWritableTagNames {
  webauthn?: string;
}

export interface IConfig {
  readonly tagNames: ITagNames;
}

export interface IWritableConfig {
  tagNames?: IWritableTagNames;
}

export interface IWcBindableProperty {
  readonly name: string;
  readonly event: string;
  readonly getter?: (event: Event) => any;
}

export interface IWcBindableInput {
  readonly name: string;
  readonly attribute?: string;
}

export interface IWcBindableCommand {
  readonly name: string;
  readonly async?: boolean;
}

export interface IWcBindable {
  readonly protocol: "wc-bindable";
  readonly version: 1;
  readonly properties: IWcBindableProperty[];
  readonly inputs?: IWcBindableInput[];
  readonly commands?: IWcBindableCommand[];
}

export type WebAuthnMode = "register" | "authenticate";

/** The request `<passkey-auth>` is about to send, as a `requestHeaders` function sees it. */
export interface WebAuthnRequestInfo {
  /** `"challenge"` for `challenge-url`, `"verify"` for `verify-url`. */
  readonly phase: "challenge" | "verify";
  readonly mode: WebAuthnMode;
  /** The endpoint as the attribute gives it, not resolved. */
  readonly url: string;
}

/** Header names and values, all strings. */
export type WebAuthnHeaders = Readonly<Record<string, string>>;

/**
 * Extra headers for the challenge and verify requests: an object or a
 * `Headers`, or a function called for each request, which must answer
 * synchronously.
 */
export type WebAuthnRequestHeaders =
  | WebAuthnHeaders
  | Headers
  | ((request: WebAuthnRequestInfo) => WebAuthnHeaders | Headers | null | undefined);

/**
 * The error `<passkey-auth>` reports when an endpoint answers with a status
 * outside 2xx. Every other failure (an abort, a timeout, a refusal by the
 * authenticator, a lost connection) keeps its own error and has no `status`.
 */
export interface WebAuthnRequestError extends Error {
  /** Which request failed. */
  readonly phase: "challenge" | "verify";
  /** The HTTP status of the answer. */
  readonly status: number;
}

export type WebAuthnStatus =
  | "idle"
  | "challenging"
  | "creating"    // browser is running navigator.credentials.create()
  | "asserting"   // browser is running navigator.credentials.get()
  | "verifying"   // server is verifying the attestation/assertion
  | "completed"
  | "error";

export type UserVerificationRequirement = "required" | "preferred" | "discouraged";
export type AttestationConveyancePreference = "none" | "indirect" | "direct" | "enterprise";
export type ResidentKeyRequirement = "discouraged" | "preferred" | "required";
export type AuthenticatorAttachment = "platform" | "cross-platform";

/** User handle as surfaced by the Core and Shell. `id` is a stable identifier. */
export interface WebAuthnUser {
  id: string;
  name: string;
  displayName: string;
}

/**
 * Persisted credential record. `publicKey` is the credential's COSE-encoded
 * public key as produced by the verifier; the store is opaque to the format.
 * `counter` is WebAuthn's signCount — monotonically increasing across
 * successful assertions, used to detect cloned authenticators.
 */
export interface CredentialRecord {
  credentialId: string;         // base64url
  userId: string;
  publicKey: string;            // base64url
  counter: number;
  transports?: string[];
  createdAt: number;            // epoch ms
}

/**
 * One issued challenge. The Core writes a fresh slot on every
 * `createRegistrationChallenge` / `createAuthenticationChallenge` and the
 * verify path consumes it exactly once. The slot is bound to a browser
 * session (typically the application's own cookie). Without that binding,
 * any concurrent WebAuthn ceremony could consume another user's challenge
 * and re-route the credential to the wrong account.
 */
export interface ChallengeSlot {
  challenge: string;            // base64url
  mode: WebAuthnMode;
  userId?: string;              // registration: pre-assigned; auth: resolved after verify
  createdAt: number;
}

/**
 * `key` is opaque to the store: the Core builds it from the session id and the
 * challenge (`<sessionId>:<challenge>`), so one session can hold several live
 * challenges — two tabs, or a registration next to a sign-in — and one
 * ceremony cannot consume the challenge of another. A slot that is never taken
 * is not overwritten by the next one, so the store must expire slots by
 * itself, no earlier than the Core's `challengeTtlMs`.
 */
export interface IChallengeStore {
  put(key: string, slot: ChallengeSlot): Promise<void>;
  /** Consume-once: read AND delete. Returning the same challenge twice is a
   *  replay window — the store is obligated to atomic take-or-nothing
   *  (Redis: `GETDEL`, not `GET` followed by `DEL`). */
  take(key: string): Promise<ChallengeSlot | null>;
}

export interface ICredentialStore {
  /** Insert-only: reject when `credentialId` is already stored (a unique
   *  constraint). The Core looks for a duplicate first, but two registrations
   *  at the same time both pass that look-up; a store that overwrites would
   *  hand the first user's credential to the second. */
  put(record: CredentialRecord): Promise<void>;
  getById(credentialId: string): Promise<CredentialRecord | null>;
  listByUser(userId: string): Promise<CredentialRecord[]>;
  /** Persist the new counter after a successful assertion. The Core compares
   *  it with the record it read earlier, so two assertions at the same time
   *  can both pass that comparison. A store that compares and writes in one
   *  step (`UPDATE … SET counter = :c WHERE id = :id AND (:c = 0 OR counter < :c)`)
   *  resolves `false` when nothing was updated, and the Core then refuses the
   *  assertion as a possible clone. `counter` 0 means that the authenticator
   *  does not count: never answer `false` for it. Resolving nothing keeps the
   *  Core's own comparison as the only one. */
  updateCounter(credentialId: string, counter: number): Promise<void | boolean>;
}

/**
 * Registration response from navigator.credentials.create(), serialized to
 * JSON as PublicKeyCredential#toJSON() would produce. We model it loosely —
 * the concrete shape is enforced by the verifier, not this Core.
 */
export interface RegistrationResponseJSON {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: string[];
    [key: string]: unknown;
  };
  clientExtensionResults?: Record<string, unknown>;
  authenticatorAttachment?: AuthenticatorAttachment;
}

export interface AuthenticationResponseJSON {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string;
    [key: string]: unknown;
  };
  clientExtensionResults?: Record<string, unknown>;
  authenticatorAttachment?: AuthenticatorAttachment;
}

export interface PublicKeyCredentialCreationOptionsJSON {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
  timeout?: number;
  excludeCredentials?: Array<{ id: string; type: "public-key"; transports?: string[] }>;
  authenticatorSelection?: {
    authenticatorAttachment?: AuthenticatorAttachment;
    residentKey?: ResidentKeyRequirement;
    /** Sent with `residentKey: "required"`, for browsers of WebAuthn Level 1. */
    requireResidentKey?: boolean;
    userVerification?: UserVerificationRequirement;
  };
  attestation?: AttestationConveyancePreference;
}

export interface PublicKeyCredentialRequestOptionsJSON {
  challenge: string;
  timeout?: number;
  rpId: string;
  allowCredentials?: Array<{ id: string; type: "public-key"; transports?: string[] }>;
  userVerification?: UserVerificationRequirement;
}

/** Verified registration result handed back to the Core so it can persist. */
export interface VerifiedRegistration {
  credentialId: string;        // base64url
  publicKey: string;           // base64url (COSE)
  counter: number;
  transports?: string[];
}

export interface VerifiedAuthentication {
  credentialId: string;
  /** The signCount of the assertion: an integer, 0 when the authenticator does
   *  not count. Anything else is refused as a fault of the verifier, because
   *  storing it would switch the clone check off for that credential. */
  newCounter: number;
}

/**
 * Pluggable verifier abstraction. The Core orchestrates challenge +
 * persistence; the verifier owns cryptographic signature checking and
 * CBOR/COSE parsing. `@simplewebauthn/server` is the reference adapter,
 * but any implementation that fulfills this interface works.
 *
 * Throwing means "this response is not valid": the Core answers with one
 * generic message (400 from the shipped handlers) and keeps the thrown error
 * as `cause`. When the verifier itself cannot run (a missing library, an
 * unreachable KMS), throw an error with `status: 500` and
 * `clientVisible: false`, so that the failure is not reported as the client's.
 *
 * Symmetrical with `IS3Provider` in `@wc-bindable/s3` — same
 * dependency-injection shape, same "core owns decisions, provider owns
 * wire format" split.
 */
export interface IWebAuthnVerifier {
  verifyRegistration(params: {
    response: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string | string[];
    expectedRPID: string;
    requireUserVerification: boolean;
    /** The conveyance preference the option blob asked for. It is a preference:
     *  the browser may answer with `none`, and synced passkeys do. A verifier
     *  that must have an attestation decides here, against its own trust
     *  anchors. */
    attestation?: AttestationConveyancePreference;
  }): Promise<VerifiedRegistration>;

  verifyAuthentication(params: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string | string[];
    expectedRPID: string;
    credential: CredentialRecord;
    requireUserVerification: boolean;
  }): Promise<VerifiedAuthentication>;
}

export interface WebAuthnCoreOptions {
  rpId: string;
  rpName: string;
  origin: string | string[];
  challengeStore: IChallengeStore;
  credentialStore: ICredentialStore;
  verifier: IWebAuthnVerifier;
  /** UV requirement applied to issued challenges. Default `"preferred"`; only
   *  `"required"` makes verify refuse a response without user verification. */
  userVerification?: UserVerificationRequirement;
  /** Attestation conveyance preference for registration. Default `"none"`. Not
   *  enforced by the Core — see `IWebAuthnVerifier.verifyRegistration`. */
  attestation?: AttestationConveyancePreference;
  /** Whether registration must create a discoverable credential. Default
   *  `"required"`: sign-in is usernameless by default, and a credential that is
   *  not discoverable cannot be used for it. Choose another value only when
   *  every sign-in is targeted through `resolveAuthenticationUserId`. */
  residentKey?: ResidentKeyRequirement;
  /** Accept a ceremony that ran in an iframe of another origin
   *  (`clientDataJSON.crossOrigin`). Default `false`. */
  allowCrossOrigin?: boolean;
  /** Browser timeout hint injected into issued option blobs (ms). Sent no longer
   *  than `challengeTtlMs`, since an answer after that is refused. */
  timeout?: number;
  /** Challenge byte length. 32 is the WebAuthn spec-recommended floor. */
  challengeBytes?: number;
  /** Challenge TTL in ms. Slots older than this are rejected by verify. */
  challengeTtlMs?: number;
}

export interface WebAuthnValues {
  status: WebAuthnStatus;
  credentialId: string;
  user: WebAuthnUser | null;
  error: Error | null;
}

export interface WebAuthnShellValues extends WebAuthnValues {
  trigger: boolean;
}
