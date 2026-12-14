import { test, expect, type CDPSession, type Page } from "@playwright/test";
import { startServer } from "./server.js";

let server: Awaited<ReturnType<typeof startServer>>;

test.beforeAll(async () => {
  server = await startServer(0);
});

test.afterAll(async () => {
  await server.close();
});

test.beforeEach(() => {
  // Per-test reset of in-memory stores so credential carryover does not
  // contaminate independent specs.
  server.reset();
});

/**
 * Install a Chromium virtual authenticator via CDP. Returns the
 * authenticatorId so the test can later query / mutate it (e.g. fetch
 * the persisted credentials, change UV state, simulate user dismissal).
 *
 * Why CDP and not WebAuthn-the-real-thing: there is no real authenticator
 * in CI. Chromium's virtual authenticator implements the CTAP protocol
 * end-to-end inside the browser process, so navigator.credentials.create()
 * / .get() run their full code paths and produce valid attestation /
 * assertion blobs — exactly what the Shell serializes onto the wire.
 */
async function installVirtualAuthenticator(
  page: Page,
  { hasResidentKey = true, presence = true } = {},
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const result = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey,
      hasUserVerification: true,
      isUserVerified: true,
      // Off: nobody touches the authenticator, and the prompt stays open.
      automaticPresenceSimulation: presence,
    },
  });
  return { cdp, authenticatorId: result.authenticatorId };
}

test("registers a passkey end-to-end through a real Chromium virtual authenticator", async ({ page }) => {
  await installVirtualAuthenticator(page);
  await page.goto(`http://localhost:${server.port}/client.html`);

  await page.evaluate(() => (window as any).runRegister({
    "user-id": "alice",
    "user-name": "alice@example.com",
    "user-display-name": "Alice",
  }));

  await expect(page.locator("#status")).toHaveText("done");
  const result = JSON.parse(await page.locator("#results").textContent() ?? "{}");

  expect(result.error).toBeUndefined();
  expect(result.status).toBe("completed");
  expect(result.statuses).toEqual(["challenging", "creating", "verifying", "completed"]);
  expect(result.credentialId).toMatch(/^[A-Za-z0-9_-]+$/);  // base64url
  expect(result.user).toEqual({ id: "alice", name: "alice@test", displayName: "alice" });
});

test("authenticates with a previously-registered passkey", async ({ page }) => {
  await installVirtualAuthenticator(page);
  await page.goto(`http://localhost:${server.port}/client.html`);

  // Register first.
  await page.evaluate(() => (window as any).runRegister({
    "user-id": "alice",
    "user-name": "alice@example.com",
    "user-display-name": "Alice",
  }));
  await expect(page.locator("#status")).toHaveText("done");
  const reg = JSON.parse(await page.locator("#results").textContent() ?? "{}");
  expect(reg.status).toBe("completed");

  // Now authenticate. Default handler config ignores client-supplied
  // userId, so this exercises the usernameless / discoverable-credential
  // flow — the virtual authenticator returns the registered passkey
  // because hasResidentKey: true and isUserVerified: true.
  await page.evaluate(() => (window as any).runAuthenticate());
  await expect(page.locator("#status")).toHaveText("done");
  const auth = JSON.parse(await page.locator("#results").textContent() ?? "{}");

  expect(auth.error).toBeUndefined();
  expect(auth.status).toBe("completed");
  expect(auth.statuses).toEqual(["challenging", "asserting", "verifying", "completed"]);
  expect(auth.credentialId).toBe(reg.credentialId);
  expect(auth.user).toEqual({ id: "alice", name: "alice@test", displayName: "alice" });
});

test("status events arrive in order and credentialId is the base64url wire form", async ({ page }) => {
  // Cross-cut sanity over the wire: the Shell must surface the exact
  // status sequence its consumers bind to (challenging → creating →
  // verifying → completed) AND the credentialId it exposes must be the
  // base64url string the server persisted, not the raw binary the
  // authenticator returned. A regression in either would silently break
  // any framework adapter that watches `status` or that round-trips
  // `credentialId` to a backend.
  await installVirtualAuthenticator(page);
  await page.goto(`http://localhost:${server.port}/client.html`);

  await page.evaluate(() => (window as any).runRegister({
    "user-id": "dave",
    "user-name": "dave@example.com",
    "user-display-name": "Dave",
  }));
  await expect(page.locator("#status")).toHaveText("done");
  const result = JSON.parse(await page.locator("#results").textContent() ?? "{}");

  expect(result.status).toBe("completed");
  expect(result.statuses).toEqual(["challenging", "creating", "verifying", "completed"]);
  // base64url alphabet only; no padding.
  expect(result.credentialId).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(result.credentialId).not.toContain("=");
});

// Edge cases (re-registration excludeCredentials, NotAllowedError /
// authenticator-cannot-UV) are intentionally NOT exercised here — the
// Chromium virtual authenticator's behavior in those scenarios shifts
// across Chromium versions and produces flaky e2e signal. Both code
// paths are pinned deterministically in the unit + integration suites
// (see __tests__/webAuthnCore.test.ts for the duplicate guard and
// __tests__/webAuthnShell.test.ts for NotAllowedError handling).

/** Create the element with its attributes and keep it, with the outcome of
 *  `start()`, on `window`. `then` runs in the same task as `start()`. */
async function startRegistration(page: Page, userId: string, then = ""): Promise<void> {
  await page.evaluate(({ userId, then }) => {
    const w = window as any;
    const el = w.el = document.createElement("passkey-auth") as any;
    for (const [k, v] of Object.entries({
      mode: "register", "challenge-url": "/api/webauthn/challenge", "verify-url": "/api/webauthn/verify",
      "user-id": userId, "user-name": userId, "user-display-name": userId,
    })) el.setAttribute(k, v);
    el.requestHeaders = w.SESSION_HEADERS;
    document.body.append(el);
    w.outcome = el.start().then(() => "resolved", (e: Error) => e.name);
    if (then === "abort") el.abort();
    if (then === "remove") el.remove();
  }, { userId, then });
}
const outcome = (page: Page) => page.evaluate(() => (window as any).outcome);

for (const then of ["abort", "remove"]) {
  test(`${then} in the same task as start() registers nothing`, async ({ page }) => {
    const { cdp, authenticatorId } = await installVirtualAuthenticator(page);
    await page.goto(`http://localhost:${server.port}/client.html`);
    await startRegistration(page, "erin", then);
    expect(await outcome(page)).toBe("AbortError");
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials).toEqual([]);
  });
}

test("moving the element while the prompt is open does not dismiss it", async ({ page }) => {
  await installVirtualAuthenticator(page, { presence: false });
  await page.goto(`http://localhost:${server.port}/client.html`);
  await startRegistration(page, "frank");
  await page.waitForFunction(() => (window as any).el.status === "creating");
  const afterMove = await page.evaluate(async () => {
    const w = window as any;
    const portal = document.createElement("div");
    document.body.prepend(portal);
    portal.append(w.el);
    const waiting = new Promise((r) => setTimeout(() => r("still open"), 500));
    return [await Promise.race([w.outcome, waiting]), w.el.status];
  });
  expect(afterMove).toEqual(["still open", "creating"]);
  // Removing it for good does.
  await page.evaluate(() => (window as any).el.remove());
  expect(await outcome(page)).toBe("AbortError");
});

test("two pages of one session can register at the same time", async ({ page, context }) => {
  const other = await context.newPage();
  for (const [p, user] of [[page, "grace"], [other, "heidi"]] as const) {
    await installVirtualAuthenticator(p);
    await p.goto(`http://localhost:${server.port}/client.html`);
    // Hold the ceremony between its challenge and the prompt.
    await p.evaluate(() => {
      const create = navigator.credentials.create.bind(navigator.credentials);
      const gate = new Promise<void>((resolve) => { (window as any).openGate = resolve; });
      navigator.credentials.create = async (options) => { await gate; return create(options); };
    });
    await startRegistration(p, user);
    await p.waitForFunction(() => (window as any).el.status === "creating");
  }
  // Both challenges are out. Answer the older one first.
  for (const p of [page, other]) {
    await p.bringToFront();
    await p.evaluate(() => (window as any).openGate());
    expect(await outcome(p)).toBe("resolved");
  }
});

test("an authenticator that cannot hold a discoverable credential is refused at registration", async ({ page }) => {
  // Not at the first sign-in, when the user believes to have a passkey.
  await installVirtualAuthenticator(page, { hasResidentKey: false });
  await page.goto(`http://localhost:${server.port}/client.html`);
  await startRegistration(page, "ivan");
  expect(await outcome(page)).toBe("NotAllowedError");
});

test("properties assigned before the element is defined are taken over", async ({ page }) => {
  await installVirtualAuthenticator(page);
  await page.goto(`http://localhost:${server.port}/client.html?late`);
  await page.waitForFunction(() => (window as any).bootstrap);
  const result = await page.evaluate(async () => {
    const w = window as any;
    const el = document.createElement("passkey-auth") as any;
    document.body.append(el);
    Object.assign(el, {
      trigger: true, mode: "register", challengeUrl: "/api/webauthn/challenge", verifyUrl: "/api/webauthn/verify",
      userId: "judy", userName: "judy", userDisplayName: "Judy", requestHeaders: w.SESSION_HEADERS,
    });
    const done = new Promise<void>((resolve) => el.addEventListener("passkey-auth:status-changed", (e: any) => {
      if (e.detail === "completed" || e.detail === "error") resolve();
    }));
    w.bootstrap();
    await done;
    return { status: el.status, user: el.user?.id, trigger: el.trigger };
  });
  expect(result).toEqual({ status: "completed", user: "judy", trigger: false });
});
