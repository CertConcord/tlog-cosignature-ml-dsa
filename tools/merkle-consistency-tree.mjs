// RFC 6962 Section 2.1 tree hashing and Section 2.1.2 consistency proof generation for vector building.
import { createHash } from 'node:crypto';

const sha = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
export const leafHash = data => sha(Buffer.from([0]), data);
const split = n => { let k = 1; while (k * 2 < n) k *= 2; return k; };

export function treeHash(leaves) {
  if (leaves.length === 0) return sha();
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return sha(Buffer.from([1]), treeHash(leaves.slice(0, k)), treeHash(leaves.slice(k)));
}

function subproof(m, leaves, complete) {
  const n = leaves.length;
  if (m === n) return complete ? [] : [treeHash(leaves)];
  const k = split(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), complete), treeHash(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), treeHash(leaves.slice(0, k))];
}

export const consistencyProof = (m, leaves) => (m === 0 || m === leaves.length ? [] : subproof(m, leaves, true));
