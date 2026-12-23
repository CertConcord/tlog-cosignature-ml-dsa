import { types as utilTypes } from 'node:util';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { admitMlDsa44PublicKey, admitMlDsa87PublicKey, isMlDsa44Key, snapshotEd25519LogKey } from './extension.mjs';

const failure = code => Object.assign(new Error(code), { code });

// A native public Ed25519 key, or a native ML-DSA-44 or ML-DSA-87 key (public,
// or private reduced to its public key). ML-DSA-44 log keys carry the C2SP key ID
// under type 0x06 and ML-DSA-87 log keys under the reserved 0xff type; the name
// must follow the C2SP name grammar. ML-DSA-44 log keys are used only to verify.
function snapshotLogKey(name, publicKey) {
  let ed25519;
  try { ed25519 = snapshotEd25519LogKey(publicKey); } catch { ed25519 = null; }
  if (ed25519 !== null) return Object.freeze({ name, algorithm: 'ed25519', publicKey: ed25519 });
  if (isMlDsa44Key(publicKey)) {
    const mlDsa44 = admitMlDsa44PublicKey(publicKey);
    return Object.freeze({ name, algorithm: 'ml-dsa-44', publicKey: mlDsa44, keyID: mlDsa44C2spKeyID(name, mlDsa44) });
  }
  const mlDsa87 = admitMlDsa87PublicKey(publicKey);
  return Object.freeze({ name, algorithm: 'ml-dsa-87', publicKey: mlDsa87, keyID: mlDsa87C2spKeyID(name, mlDsa87) });
}

// Capture every admitted name and native log public key before using a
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
      keys.push(snapshotLogKey(name, publicKey));
    }
    return Object.freeze(keys);
  } catch { throw failure(code); }
}

// A witness key admitted as an ML-DSA log key for the same exchange would let
// one key act as both the log and its witness. The admitted SPKIs are compared.
export function rejectWitnessAsLogKey(logKeys, witnessKey, code) {
  const witness = witnessKey.export({ type: 'spki', format: 'der' });
  for (const key of logKeys)
    if (key.algorithm !== 'ed25519' && key.publicKey.export({ type: 'spki', format: 'der' }).equals(witness)) throw failure(code);
}
