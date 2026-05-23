import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// The browser talks to the RP server (../rp-server, :8787) directly via CORS
// (absolute challenge-url/verify-url in src/App.vue + an x-session-id shim in
// src/main.js), so there's no dev proxy. The port must be in the RP's
// ALLOWED_ORIGINS (rp-server/server.js).
export default defineConfig({
  plugins: [
    vue({
      template: {
        compilerOptions: {
          // Tell Vue <passkey-auth> is a custom element (don't resolve as a Vue component).
          isCustomElement: (tag) => tag === "passkey-auth",
        },
      },
    }),
  ],
  server: { port: 5175, strictPort: true },
});
