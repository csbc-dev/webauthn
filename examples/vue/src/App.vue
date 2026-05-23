<script setup>
import { ref, reactive, computed } from "vue";
import { useWcBindable } from "@wc-bindable/vue";

const idle = (status) => ["idle", "completed", "error"].includes(status);
const INITIAL = { status: "idle", credentialId: "", user: null, error: null, trigger: false };

// @wc-bindable/vue: `ref` is a template ref for the element; `values` is a
// reactive view of its wc-bindable properties.
const { ref: regEl, values: reg } = useWcBindable(INITIAL);
const regForm = reactive({ id: "alice", name: "alice@example.com", display: "Alice" });
const regBusy = computed(() => !idle(reg.status));

const { ref: loginEl, values: login } = useWcBindable(INITIAL);
const loginId = ref("");
const loginBusy = computed(() => !idle(login.status));
</script>

<template>
  <main>
    <h1>🔑 passkey-auth × Vue</h1>
    <p>
      The official <code>@wc-bindable/vue</code> <code>useWcBindable</code>
      composable exposes a template <code>ref</code> and a reactive
      <code>values</code> object. Attributes bind with <code>:user-id</code>.
    </p>

    <!-- Register -->
    <section class="card">
      <h2>Register a passkey</h2>
      <label>User ID</label>
      <input v-model="regForm.id" />
      <label>Username</label>
      <input v-model="regForm.name" />
      <label>Display name</label>
      <input v-model="regForm.display" />

      <passkey-auth
        ref="regEl"
        mode="register"
        challenge-url="http://localhost:8787/api/webauthn/challenge"
        verify-url="http://localhost:8787/api/webauthn/verify"
        :user-id="regForm.id"
        :user-name="regForm.name"
        :user-display-name="regForm.display"
      ></passkey-auth>

      <button :disabled="regBusy" @click="regEl.start()">Create passkey</button>
      <p class="status">status: <span class="badge">{{ reg.status }}</span></p>
      <p v-if="reg.error" class="status err">❌ {{ reg.error.message }}</p>
      <p v-else-if="reg.credentialId" class="status ok">
        ✅ registered credential {{ reg.credentialId.slice(0, 18) }}…
      </p>
    </section>

    <!-- Authenticate -->
    <section class="card">
      <h2>Sign in with a passkey</h2>
      <label>User ID (optional — leave blank for usernameless)</label>
      <input v-model="loginId" placeholder="alice" />

      <passkey-auth
        ref="loginEl"
        mode="authenticate"
        challenge-url="http://localhost:8787/api/webauthn/challenge"
        verify-url="http://localhost:8787/api/webauthn/verify"
        :user-id="loginId || null"
      ></passkey-auth>

      <button :disabled="loginBusy" @click="loginEl.start()">Sign in</button>
      <p class="status">status: <span class="badge">{{ login.status }}</span></p>
      <p v-if="login.error" class="status err">❌ {{ login.error.message }}</p>
      <p v-else-if="login.user" class="status ok">
        ✅ signed in as {{ login.user.displayName }} ({{ login.user.id }})
      </p>
    </section>
  </main>
</template>
