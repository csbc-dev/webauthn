import { useRef, useCallback, useState } from "react";
import { useWcBindable } from "@wc-bindable/react";

// Absolute URLs to the RP server (../rp-server) — the browser calls it directly
// (cross-origin + CORS); src/main.jsx adds the x-session-id header.
const RP = "http://localhost:8787";
const ENDPOINTS = {
  "challenge-url": `${RP}/api/webauthn/challenge`,
  "verify-url": `${RP}/api/webauthn/verify`,
};

// The reactive surface of <passkey-auth>, with the initial values the hook
// seeds before the element mounts.
const INITIAL = { status: "idle", credentialId: "", user: null, error: null, trigger: false };

const isBusy = (status) => !["idle", "completed", "error"].includes(status ?? "idle");

function Status({ status, error, ok }) {
  return (
    <>
      <p className="status">
        status: <span className="badge">{status ?? "idle"}</span>
      </p>
      {error ? (
        <p className="status err">❌ {error.message}</p>
      ) : ok ? (
        <p className="status ok">{ok}</p>
      ) : null}
    </>
  );
}

function RegisterCard() {
  // @wc-bindable/react: bindRef is a callback ref; `values` is React state
  // kept in sync with the element's reactive properties.
  const [bindRef, values] = useWcBindable(INITIAL);
  // Keep our own ref too, so we can call the start() command on click.
  const elRef = useRef(null);
  const ref = useCallback((node) => { elRef.current = node; bindRef(node); }, [bindRef]);

  const [form, setForm] = useState({ id: "alice", name: "alice@example.com", display: "Alice" });
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  return (
    <section className="card">
      <h2>Register a passkey</h2>
      <label>User ID</label>
      <input value={form.id} onChange={set("id")} />
      <label>Username</label>
      <input value={form.name} onChange={set("name")} />
      <label>Display name</label>
      <input value={form.display} onChange={set("display")} />

      {/* React forwards these hyphenated props to the custom element. */}
      <passkey-auth
        ref={ref}
        mode="register"
        user-id={form.id}
        user-name={form.name}
        user-display-name={form.display}
        {...ENDPOINTS}
      />

      <button disabled={isBusy(values.status)} onClick={() => elRef.current?.start()}>
        Create passkey
      </button>
      <Status
        status={values.status}
        error={values.error}
        ok={values.credentialId ? `✅ registered credential ${values.credentialId.slice(0, 18)}…` : null}
      />
    </section>
  );
}

function LoginCard() {
  const [bindRef, values] = useWcBindable(INITIAL);
  const elRef = useRef(null);
  const ref = useCallback((node) => { elRef.current = node; bindRef(node); }, [bindRef]);
  const [userId, setUserId] = useState("");

  return (
    <section className="card">
      <h2>Sign in with a passkey</h2>
      <label>User ID (optional — leave blank for usernameless)</label>
      <input value={userId} placeholder="alice" onChange={(e) => setUserId(e.target.value)} />

      <passkey-auth
        ref={ref}
        mode="authenticate"
        {...(userId ? { "user-id": userId } : {})}
        {...ENDPOINTS}
      />

      <button disabled={isBusy(values.status)} onClick={() => elRef.current?.start()}>
        Sign in
      </button>
      <Status
        status={values.status}
        error={values.error}
        ok={values.user ? `✅ signed in as ${values.user.displayName} (${values.user.id})` : null}
      />
    </section>
  );
}

export default function App() {
  return (
    <main>
      <h1>🔑 passkey-auth × React</h1>
      <p>
        The official <code>@wc-bindable/react</code> <code>useWcBindable</code>{" "}
        hook syncs the element's reactive surface to React state. No
        <code>useEffect</code>-based ceremony logic — it all lives inside
        <code> &lt;passkey-auth&gt;</code>.
      </p>
      <RegisterCard />
      <LoginCard />
    </main>
  );
}
