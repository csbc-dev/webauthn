import { bootstrapWebAuthn } from "@csbc-dev/webauthn";
import { bind } from "@wc-bindable/core";

// Define <passkey-auth> (idempotent). Rename via
// bootstrapWebAuthn({ tagNames: { webauthn: "my-passkey" } }) if you like.
bootstrapWebAuthn();

// ---------------------------------------------------------------------------
// DEMO session shim.
//
// The Shell sends every challenge/verify fetch with credentials:"include" but
// adds no custom headers, so we attach a stable per-tab id as `x-session-id`
// by wrapping window.fetch. REAL apps don't do this — they carry an httpOnly,
// SameSite session cookie (which credentials:"include" already sends) and
// validate a CSRF token on the server.
// ---------------------------------------------------------------------------
const SID = localStorage.getItem("demo-sid") ?? crypto.randomUUID();
localStorage.setItem("demo-sid", SID);
const nativeFetch = window.fetch.bind(window);
window.fetch = (input, init = {}) => {
  const headers = new Headers(init.headers);
  headers.set("x-session-id", SID);
  return nativeFetch(input, { ...init, headers });
};

const $ = (id) => document.getElementById(id);
const isBusy = (status) => !["idle", "completed", "error"].includes(status);

// ---------------------------------------------------------------------------
// `bind()` from @wc-bindable/core is the framework-neutral adapter: it reads
// <passkey-auth>'s wcBindable schema, eagerly delivers each property's initial
// value, then calls our callback (name, value) on every change. No manual
// addEventListener, and no framework required.
// ---------------------------------------------------------------------------
const reg = $("register");
const regBtn = $("reg-btn");
const regOut = $("reg-out");

bind(reg, (name, value) => {
  switch (name) {
    case "status":
      $("reg-status").textContent = value;
      regBtn.disabled = isBusy(value);
      break;
    case "error":
      if (value) { regOut.className = "status err"; regOut.textContent = `❌ ${value.message}`; }
      break;
    case "credentialId":
      if (value) { regOut.className = "status ok"; regOut.textContent = `✅ registered credential ${value.slice(0, 18)}…`; }
      break;
  }
});

regBtn.addEventListener("click", () => {
  // Inputs are plain attributes; the Shell reads them fresh at start() time.
  reg.setAttribute("user-id", $("reg-id").value.trim());
  reg.setAttribute("user-name", $("reg-name").value.trim());
  reg.setAttribute("user-display-name", $("reg-display").value.trim());
  regOut.textContent = "";
  reg.start(); // the "start" command — runs the full ceremony
});

const login = $("login");
const loginBtn = $("login-btn");
const loginOut = $("login-out");

bind(login, (name, value) => {
  switch (name) {
    case "status":
      $("login-status").textContent = value;
      loginBtn.disabled = isBusy(value);
      break;
    case "error":
      if (value) { loginOut.className = "status err"; loginOut.textContent = `❌ ${value.message}`; }
      break;
    case "user":
      if (value) { loginOut.className = "status ok"; loginOut.textContent = `✅ signed in as ${value.displayName} (${value.id})`; }
      break;
  }
});

loginBtn.addEventListener("click", () => {
  const id = $("login-id").value.trim();
  if (id) login.setAttribute("user-id", id);
  else login.removeAttribute("user-id"); // usernameless / discoverable flow
  loginOut.textContent = "";
  login.start();
});
