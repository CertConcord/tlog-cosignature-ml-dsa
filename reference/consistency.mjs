import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';

// RFC 6962 Section 2.1.2 Merkle consistency proofs, verified with the
// RFC 9162 Section 2.1.4.2 procedure, for the tlog-witness add-checkpoint call.
export const maxConsistencyProofHashes = 63;
// Keep verification independent of the publicly mutable reference bytes.
const canonicalEmptyTreeHash = createHash('sha256').digest();
export const emptyTreeHash = Buffer.from(canonicalEmptyTreeHash);
const nativeEquals = Buffer.prototype.equals;
const nativeByteLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const nodeHash = (left, right) => createHash('sha256').update(Buffer.from([1])).update(left).update(right).digest();
const isHash = value => !utilTypes.isProxy(value) && Buffer.isBuffer(value) && utilTypes.isUint8Array(value) &&
  Reflect.apply(nativeByteLength, value, []) === 32;
const same = (a, b) => Reflect.apply(nativeEquals, a, [b]);

export function verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof) {
  if (typeof oldSize !== 'bigint' || typeof newSize !== 'bigint' || oldSize < 0n || oldSize > newSize || newSize > 0xffffffffffffffffn) return false;
  if (!isHash(oldRoot) || !isHash(newRoot) || utilTypes.isProxy(proof) || !Array.isArray(proof)) return false;
  // Read the length once: it bounds both the node limit and the admitted range,
  // so an index getter that grows or shrinks the array cannot move that range.
  const count = proof.length;
  if (count > maxConsistencyProofHashes) return false;
  const nodes = [];
  for (let index = 0; index < count; index++) {
    if (!Object.hasOwn(proof, index)) return false;
    const node = proof[index];
    if (!isHash(node)) return false;
    nodes.push(node);
  }
  if (oldSize === 0n) return nodes.length === 0 && same(oldRoot, canonicalEmptyTreeHash) &&
    (newSize !== 0n || same(newRoot, canonicalEmptyTreeHash));
  if (oldSize === newSize) return nodes.length === 0 && same(oldRoot, newRoot);
  const path = (oldSize & (oldSize - 1n)) === 0n ? [oldRoot, ...nodes] : nodes;
  if (path.length === 0) return false;
  let fn = oldSize - 1n;
  let sn = newSize - 1n;
  while ((fn & 1n) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = path[0];
  let sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && same(fr, oldRoot) && same(sr, newRoot);
}
