/** Child for the concurrent-first-run key test: wait for a shared start time, then load or create the key. */
import { loadOrCreateKeyPair } from "../../src/server/keys.js";

const [home, startAt] = process.argv.slice(2);
while (Date.now() < Number(startAt)) {
  // spin so every child reaches loadOrCreateKeyPair at the same moment
}
process.stdout.write(loadOrCreateKeyPair(home!).publicKeyB64);
