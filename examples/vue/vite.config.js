import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

export default defineConfig({
  plugins: [
    vue({
      template: {
        compilerOptions: {
          // Tell Vue that <passkey-auth> is a custom element so it does not
          // warn / try to resolve it as a Vue component, and so it binds
          // attributes/props to the real DOM element.
          isCustomElement: (tag) => tag === "passkey-auth",
        },
      },
    }),
  ],
  server: {
    port: 5175,
    strictPort: true,
    proxy: {
      "/api": { target: "http://localhost:8787", changeOrigin: true },
    },
  },
});
