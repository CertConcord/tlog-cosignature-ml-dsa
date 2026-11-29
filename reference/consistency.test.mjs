import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyTreeHash, maxConsistencyProofHashes, verifyConsistency } from './consistency.mjs';
import { consistencyProof, leafHash, treeHash } from '../tools/merkle-consistency-tree.mjs';

// Proofs come from the separate RFC 6962 Section 2.1.2 PROOF generator in tools/.
const leaves = Array.from({ length: 40 }, (_, index) => leafHash(Buffer.from(`consistency-leaf-${index}`, 'ascii')));
const roots = Array.from({ length: 41 }, (_, n) => treeHash(leaves.slice(0, n)));
const proofs = new Map();
const proofFor = (m, n) => {
  const key = `${m}:${n}`;
  if (!proofs.has(key)) proofs.set(key, consistencyProof(m, leaves.slice(0, n)));
  return proofs.get(key);
};
const check = (m, n, proof, oldRoot = roots[m], newRoot = roots[n]) => verifyConsistency(BigInt(m), BigInt(n), oldRoot, newRoot, proof);

test('every RFC 6962 proof up to 40 leaves verifies, including power-of-two old sizes', () => {
  let count = 0;
  for (let n = 1; n <= 40; n++) for (let m = 0; m <= n; m++) { assert.equal(check(m, n, proofFor(m, n)), true, `${m}->${n}`); count++; }
  assert.equal(count, 860);
  for (const m of [1, 2, 4, 8, 16, 32]) for (let n = m + 1; n <= 40; n++) assert.equal(check(m, n, proofFor(m, n)), true, `${m}->${n}`);
});

test('a proof for one old size never verifies as another old size', () => {
  for (let n = 2; n <= 40; n++) for (let real = 1; real < n; real++) for (let claimed = 1; claimed < n; claimed++) {
    if (claimed !== real) assert.equal(check(claimed, n, proofFor(real, n)), false, `${real} as ${claimed} -> ${n}`);
  }
  // A 7->8 proof must not pass as 6->8.
  assert.equal(check(6, 8, proofFor(7, 8)), false);
});

// Pinned inputs where an implementation that skips the in-loop or final sn
// checks would accept a proof for a different old or new size.
const pinned = [
  { proof: [7, 8], claimed: [6, 8], roots: [7, 8], note: 'in-loop sn check' },
  { proof: [7, 8], claimed: [6, 7], roots: [7, 8], note: 'in-loop sn check' },
  { proof: [1, 2], claimed: [1, 3], roots: [1, 2], note: 'final sn check' },
  { proof: [1, 2], claimed: [1, 4], roots: [1, 2], note: 'final sn check' },
  { proof: [1, 2], claimed: [1, 5], roots: [1, 2], note: 'final sn check' },
];
test('pinned size-confusion inputs are rejected', () => {
  for (const item of pinned) {
    assert.equal(check(item.claimed[0], item.claimed[1], proofFor(...item.proof), roots[item.roots[0]], roots[item.roots[1]]), false,
      `${item.proof.join('->')} as ${item.claimed.join('->')} (${item.note})`);
  }
});

test('changed, shortened, extended and re-rooted proofs fail', () => {
  for (let n = 2; n <= 40; n++) for (let m = 1; m < n; m++) {
    const proof = proofFor(m, n);
    proof.forEach((_, index) => {
      const changed = proof.map(hash => Buffer.from(hash));
      changed[index][index % 32] ^= 1;
      assert.equal(check(m, n, changed), false);
    });
    assert.equal(check(m, n, proof.slice(0, -1)), false);
    assert.equal(check(m, n, [...proof, roots[n]]), false);
    assert.equal(check(m, n, proof, Buffer.alloc(32)), false);
    assert.equal(check(m, n, proof, roots[m], Buffer.alloc(32)), false);
  }
});

test('boundary rules for empty, equal and oversized inputs', () => {
  assert.equal(emptyTreeHash.equals(roots[0]), true);
  assert.equal(check(0, 5, []), true);
  assert.equal(check(0, 5, [roots[1]]), false);
  assert.equal(check(5, 5, []), true);
  assert.equal(check(5, 5, [], roots[5], roots[6]), false);
  assert.equal(check(6, 5, []), false);
  assert.equal(verifyConsistency(1n, 2n, roots[1], roots[2], Array(maxConsistencyProofHashes + 1).fill(roots[1])), false);
  assert.equal(verifyConsistency(1, 2, roots[1], roots[2], proofFor(1, 2)), false);
});
