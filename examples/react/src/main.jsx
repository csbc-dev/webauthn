import { createRoot } from "react-dom/client";
import { bootstrapWebAuthn } from "@csbc-dev/webauthn";
import App from "./App.jsx";

// Define <passkey-auth> before React renders it, so the element is upgraded
// and its `start()` command + reactive properties exist when refs resolve.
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

createRoot(document.getElementById("root")).render(<App />);
