/**
 * Shared static delivery server for ALL front-end demos — one dependency-free
 * Node process that listens on each front-end's port and serves its files:
 *
 *   :5173  vanilla        -> ../vanilla/dist        (vite build output)
 *   :5174  react          -> ../react/dist          (vite build output)
 *   :5175  vue            -> ../vue/dist            (vite build output)
 *   :3100  wcstack-state  -> ../wcstack-state/index.html (+ config injection)
 *                            + /vendor/webauthn/ from the package build
 *
 * It does NO WebAuthn work — that's the RP server (../rp-server). Every page
 * calls the RP directly (cross-origin + CORS); the Shell's challenge-url /
 * verify-url are absolute, and an x-session-id shim travels with each request.
 *
 * Build the Vite demos first (vanilla/react/vue: `npm run build`), then:
 *   node server.js          (with ../rp-server running)
 *
 * Ports are overridable: VANILLA_PORT / REACT_PORT / VUE_PORT / WCSTACK_PORT.
 * If you change one, add http://localhost:<port> to the RP's ALLOWED_ORIGINS /
 * EXTRA_ORIGINS, since that becomes the page's WebAuthn origin.
 */
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url)); // examples/server/
const examples = resolve(here, "..");                      // examples/
const pkgDist = resolve(here, "../../dist");               // @csbc-dev/webauthn build (wcstack /vendor)
const RP_URL = process.env.RP_URL || "http://localhost:8787";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
};

function safe(root, pathname) {
  const abs = resolve(root, pathname.replace(/^\/+/, ""));
  return abs.startsWith(root) ? abs : null;
}

async function sendFile(res, abs) {
  if (!abs) { res.writeHead(403); res.end("Forbidden"); return; }
  try {
    const body = await readFile(abs);
    res.writeHead(200, { "Content-Type": MIME[extname(abs)] || "application/octet-stream" });
    res.end(body);
  } catch {
    res.writeHead(404); res.end("Not Found");
  }
}

// --- vanilla / react / vue: serve the built dist/ at the port root ---
function staticDist(distDir) {
  return async (req, res) => {
    const { pathname } = new URL(req.url || "/", "http://localhost");
    await sendFile(res, safe(distDir, pathname === "/" ? "index.html" : pathname));
  };
}

// --- wcstack-state: a single self-contained file (no injection) + /vendor ---
const wcsRoot = resolve(examples, "wcstack-state");

async function wcstackHandler(req, res) {
  const { pathname } = new URL(req.url || "/", "http://localhost");
  if (pathname.startsWith("/vendor/webauthn/")) {
    // @csbc-dev/webauthn build, served until the package is published to a CDN.
    await sendFile(res, safe(pkgDist, pathname.replace(/^\/vendor\/webauthn\//, "")));
    return;
  }
  if (pathname === "/" || pathname === "/index.html") {
    await sendFile(res, resolve(wcsRoot, "index.html")); // served verbatim — one self-contained file
    return;
  }
  res.writeHead(404); res.end("Not Found");
}

const FRONTS = [
  { name: "vanilla", port: Number(process.env.VANILLA_PORT || 5173), handler: staticDist(resolve(examples, "vanilla/dist")) },
  { name: "react", port: Number(process.env.REACT_PORT || 5174), handler: staticDist(resolve(examples, "react/dist")) },
  { name: "vue", port: Number(process.env.VUE_PORT || 5175), handler: staticDist(resolve(examples, "vue/dist")) },
  { name: "wcstack-state", port: Number(process.env.WCSTACK_PORT || 3100), handler: wcstackHandler },
];

for (const f of FRONTS) {
  createServer((req, res) =>
    f.handler(req, res).catch((e) => { res.writeHead(500); res.end(String(e?.message ?? e)); }),
  ).listen(f.port, () => console.log(`  ${f.name.padEnd(14)} http://localhost:${f.port}`));
}
console.log("static delivery for all front-ends:");
console.log(`(pages call the RP server directly at ${RP_URL} — start it: cd ../rp-server && npm start)`);
