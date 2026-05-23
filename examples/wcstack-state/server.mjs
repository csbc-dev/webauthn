/**
 * Standalone @wcstack/state + <passkey-auth> demo — in the style of wcstack's
 * `state-auth0` / `state-ai`: one HTML page + one dependency-free Node server.
 *
 * There is NO package.json and NO `npm install` for this folder. `server.mjs`
 * uses only Node built-ins and does three things:
 *   1. Serves index.html (injecting `__DEMO_CONFIG__`) and sets a session cookie.
 *   2. Serves the browser build of @csbc-dev/webauthn under /vendor/webauthn/
 *      (the package isn't on a CDN yet; @wcstack/state loads from esm.run).
 *   3. Proxies POST /api/webauthn/* to the shared backend (examples/server),
 *      injecting the session id as the `x-session-id` header it expects.
 *
 * Run the shared backend first (cd ../server && npm start), then: node server.mjs
 */
import { createServer, request as httpRequest } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

const exampleRoot = fileURLToPath(new URL(".", import.meta.url));
const distRoot = resolve(exampleRoot, "../../dist"); // browser build of @csbc-dev/webauthn

const PORT = Number(process.env.PORT || 3100);
const ORIGIN = `http://localhost:${PORT}`;
const BACKEND = new URL(process.env.BACKEND || "http://localhost:8787"); // shared examples/server

const MIME = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

function readCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}

function safePath(root, pathname) {
  const absolute = resolve(root, pathname.replace(/^\/+/, ""));
  return absolute.startsWith(root) ? absolute : null;
}

// Shown in the page's "Relying Party" panel. The real rpId/origin/verifier
// live in the shared backend; the page just displays this.
function buildConfig() {
  return { ready: true, rpId: "localhost", rpName: "passkey-auth examples", origin: ORIGIN, backend: BACKEND.origin };
}

async function serveIndex(req, res) {
  let html = await readFile(resolve(exampleRoot, "index.html"), "utf8");
  html = html.replace("__DEMO_CONFIG__", JSON.stringify(buildConfig()).replaceAll("<", "\\u003c"));
  const headers = { "Content-Type": MIME[".html"] };
  // Issue a session id on first load so the later challenge/verify POSTs carry it.
  if (!readCookie(req.headers.cookie, "sid")) {
    headers["Set-Cookie"] = `sid=${randomUUID()}; Path=/; SameSite=Lax; HttpOnly`;
  }
  res.writeHead(200, headers);
  res.end(html);
}

async function serveVendor(res, pathname) {
  const filePath = safePath(distRoot, pathname.replace(/^\/vendor\/webauthn\//, ""));
  if (!filePath) { res.writeHead(403); res.end("Forbidden"); return; }
  try {
    const body = await readFile(filePath);
    res.writeHead(200, { "Content-Type": MIME[extname(filePath)] || "application/octet-stream" });
    res.end(body);
  } catch {
    res.writeHead(404); res.end("Not Found");
  }
}

// Same-origin proxy to the shared backend. The browser holds an httpOnly `sid`
// cookie (set on first page load); we translate it into the `x-session-id`
// header the shared backend's resolveSessionId reads, so that backend needs
// no changes and the browser needs no fetch shim.
function proxyApi(req, res, pathname) {
  const sid = readCookie(req.headers.cookie, "sid");
  const headers = { ...req.headers, host: BACKEND.host };
  delete headers.cookie;
  if (sid) headers["x-session-id"] = sid;

  const proxied = httpRequest(
    { protocol: BACKEND.protocol, hostname: BACKEND.hostname, port: BACKEND.port, path: pathname, method: "POST", headers },
    (backendRes) => {
      res.writeHead(backendRes.statusCode || 502, backendRes.headers);
      backendRes.pipe(res);
    },
  );
  proxied.on("error", (e) => {
    res.writeHead(502, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "shared backend unavailable — is examples/server running on " + BACKEND.origin + "?", detail: String(e.message) }));
  });
  req.pipe(proxied);
}

createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", ORIGIN);
    const path = url.pathname;
    if (req.method === "GET" && (path === "/" || path === "/index.html")) return await serveIndex(req, res);
    if (req.method === "GET" && path.startsWith("/vendor/webauthn/")) return await serveVendor(res, path);
    if (req.method === "POST" && (path === "/api/webauthn/challenge" || path === "/api/webauthn/verify")) {
      return proxyApi(req, res, path);
    }
    res.writeHead(404); res.end("Not Found");
  } catch (e) {
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "internal", detail: String(e?.message ?? e) }));
  }
}).listen(PORT, () => {
  console.log(`wcstack-state passkey demo running at ${ORIGIN}`);
  console.log(`  proxying /api/webauthn/* -> ${BACKEND.origin} (start it: cd ../server && npm start)`);
});
