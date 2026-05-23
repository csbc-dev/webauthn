import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The browser talks to the RP server (../rp-server, :8787) directly via CORS
// (absolute challenge-url/verify-url in src/App.jsx + an x-session-id shim in
// src/main.jsx), so there's no dev proxy. The port must be in the RP's
// ALLOWED_ORIGINS (rp-server/server.js).
export default defineConfig({
  plugins: [react()],
  server: { port: 5174, strictPort: true },
});
