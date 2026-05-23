/**
 * Auto-bootstrap entry — import for its side effect to register
 * `<passkey-auth>` with no further code. Mirrors the `@wcstack/*` `/auto`
 * convention so a CDN consumer can do:
 *
 *   <script type="module" src="https://esm.run/@csbc-dev/webauthn/auto"></script>
 *
 * For programmatic control (custom tag name, deferred registration) import
 * `bootstrapWebAuthn` from the package root instead and call it yourself.
 */
import { bootstrapWebAuthn } from "./bootstrapWebAuthn.js";

bootstrapWebAuthn();

export { bootstrapWebAuthn };
