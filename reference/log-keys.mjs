import { types as utilTypes } from 'node:util';
import { snapshotEd25519LogKey } from './extension.mjs';

const failure = code => Object.assign(new Error(code), { code });

// Capture every admitted name and native Ed25519 public key before using a
// caller-owned list. The returned entries cannot read the caller's records.
export function snapshotLogKeys(logKeys, code) {
  try {
    if (!Array.isArray(logKeys) || utilTypes.isProxy(logKeys)) throw failure(code);
    const count = logKeys.length;
    if (count === 0) throw failure(code);
    const keys = [];
    for (let index = 0; index < count; index++) {
      const entry = logKeys[index];
      if (!entry || typeof entry !== 'object' || utilTypes.isProxy(entry)) throw failure(code);
      const name = entry.name;
      const publicKey = entry.publicKey;
      if (typeof name !== 'string') throw failure(code);
      keys.push(Object.freeze({ name, publicKey: snapshotEd25519LogKey(publicKey) }));
    }
    return Object.freeze(keys);
  } catch { throw failure(code); }
}
