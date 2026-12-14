import { encode } from "../src/codec/base64url";
import { InMemoryChallengeStore } from "../src/stores/InMemoryChallengeStore";
import { ChallengeSlot } from "../src/types";

/** `clientDataJSON` as a browser would send it for `challenge`. The Core reads
 *  the challenge from it to find the slot, so a placeholder string will not do. */
export function clientData(challenge: string, extra: Record<string, unknown> = {}): string {
  return encode(new TextEncoder().encode(JSON.stringify({
    type: "webauthn.get", challenge, origin: "https://example.com", crossOrigin: false, ...extra,
  })));
}

/** A challenge store that remembers what was issued last, so that a test can
 *  answer it without threading the option blob through. */
export class RecordingChallengeStore extends InMemoryChallengeStore {
  keys: string[] = [];
  /** Well-formed, but never issued. */
  lastChallenge = "never-issued";

  async put(key: string, slot: ChallengeSlot): Promise<void> {
    this.keys.push(key);
    this.lastChallenge = slot.challenge;
    return super.put(key, slot);
  }

  /** Client data that answers the last challenge. */
  answer(extra: Record<string, unknown> = {}): string {
    return clientData(this.lastChallenge, extra);
  }
}
