import { defineConfig } from "vite";

// The browser talks to the RP server (../rp-server, :8787) directly via CORS —
// the <passkey-auth> challenge-url/verify-url are absolute (see index.html) and
// a session shim adds x-session-id (see src/main.js). So there's no dev proxy;
// the same setup works in `npm run dev` and via the shared static server (../server).
// The port must be in the RP's ALLOWED_ORIGINS (rp-server/server.js).
export default defineConfig({
  server: { port: 5173, strictPort: true },
});
