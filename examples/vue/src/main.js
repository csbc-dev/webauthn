import { createApp } from "vue";
import { bootstrapWebAuthn } from "@csbc-dev/webauthn";
import App from "./App.vue";

// Define <passkey-auth> before mounting so the element is upgraded when Vue
// renders it and resolves template refs.
bootstrapWebAuthn();

// DEMO session shim — see ../../rp-server/server.js (real apps use an httpOnly
// session cookie instead of this header).
const SID = localStorage.getItem("demo-sid") ?? crypto.randomUUID();
localStorage.setItem("demo-sid", SID);
const nativeFetch = window.fetch.bind(window);
window.fetch = (input, init = {}) => {
  const headers = new Headers(init.headers);
  headers.set("x-session-id", SID);
  return nativeFetch(input, { ...init, headers });
};

createApp(App).mount("#app");
