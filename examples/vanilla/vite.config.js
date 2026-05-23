import { defineConfig } from "vite";

// All four demos share one backend on :8787. The dev server proxies /api to
// it so the browser sees same-origin requests — that keeps the credentialed
// fetch (the Shell uses credentials: "include") and the WebAuthn origin check
// simple. The fixed port matches ALLOWED_ORIGINS in ../server/server.mjs.
export default defineConfig({
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://localhost:8787", changeOrigin: true },
    },
  },
});
