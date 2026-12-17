// Freeze two proof boundaries from the relock review.
// 1. tlog-witness caps a consistency proof at 63 lines, while RFC 6962 proofs within
//    u64 reach 65 hashes. The direct helper refuses a 64-hash proof that satisfies
//    every RFC 9162 hash equation and accepts the 63-hash analogue.
// 2. MTC editor's copy #385 and Appendix C.1.3 item 6: with tree size zero, a tree
//    hash differing from HASH() in one bit fails the empty-range proof.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { maxConsistencyProofHashes, verifyConsistency } from '../reference/consistency.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { processSignSubtree } from '../reference/http.mjs';
import { verifySubtreeRequest } from '../reference/transport.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest();
const hex = bytes => Buffer.from(bytes).toString('hex');
const nodeHash = (left, right) => sha(Buffer.concat([Buffer.from([1]), left, right]));

// RFC 9162 Section 2.1.4.2 run forward over chosen nodes: the resulting first and
// second roots make every hash equation hold for this path.
function rootsFor(oldSize, newSize, nodes) {
  const path = (oldSize & (oldSize - 1n)) === 0n ? null : nodes;
  assert(path);
  let fn = oldSize - 1n, sn = newSize - 1n;
  while ((fn & 1n) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    assert(sn !== 0n);
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else sr = nodeHash(sr, c);
    fn >>= 1n; sn >>= 1n;
  }
  assert.equal(sn, 0n);
  return { oldRoot: fr, newRoot: sr };
}
const nodes = count => Array.from({ length: count }, (_, i) => sha(Buffer.from(`certconcord-proof-boundary-node-${i}`, 'ascii')));
assert.equal(maxConsistencyProofHashes, 63);
const consistency = [
  { id: 'consistency-63-hashes-accepted', oldSize: 3n, newSize: 2n ** 61n + 1n, count: 63, expected: true },
  { id: 'consistency-64-hashes-over-transport-limit', oldSize: 3n, newSize: 2n ** 62n + 1n, count: 64, expected: false },
].map(item => {
  const proof = nodes(item.count);
  const { oldRoot, newRoot } = rootsFor(item.oldSize, item.newSize, proof);
  assert.equal(verifyConsistency(item.oldSize, item.newSize, oldRoot, newRoot, proof), item.expected, item.id);
  return { id: item.id, kind: 'consistency', oldSize: item.oldSize.toString(), newSize: item.newSize.toString(), oldRootHex: hex(oldRoot),
    newRootHex: hex(newRoot), proofHex: proof.map(hex), expected: item.expected ? 'VALID' : 'INVALID' };
});

// Zero-size checkpoints signed by an ML-DSA-87 witness; the range is [0, 0).
const origin = 'log.example/zero-root-bit';
const name = 'witness.example/zero-root-bit';
const at = 1700000100;
const timestamp = 1700000000n;
const witness = generateKeyPairSync('ml-dsa-87');
const hint = mlDsa87KeyID(name, witness.publicKey);
const empty = sha(Buffer.alloc(0));
const flipped = bit => { const copy = Buffer.from(empty); copy[bit >> 3] ^= 0x80 >> (bit & 7); return copy; };
const request = rootHash => {
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: 0n, root: rootHash, timestamp }),
    { key: witness.privateKey, context: Buffer.alloc(0) });
  const stamp = Buffer.alloc(8); stamp.writeBigUInt64BE(timestamp);
  const checkpoint = `${origin}\n0\n${rootHash.toString('base64')}\n\n— ${name} ${Buffer.concat([hint, stamp, signature]).toString('base64')}\n`;
  return `subtree 0 0\n${empty.toString('base64')}\n\n${checkpoint}`;
};
const zero = [
  { id: 'zero-tree-canonical-root', root: empty, expected: 'VALID', http: 200 },
  { id: 'zero-tree-root-first-bit-flipped', root: flipped(0), expected: 'SUBTREE_PROOF', http: 422 },
  { id: 'zero-tree-root-last-bit-flipped', root: flipped(255), expected: 'SUBTREE_PROOF', http: 422 },
].map(item => {
  const text = request(item.root);
  let actual;
  try { verifySubtreeRequest(text, { name, publicKey: witness.publicKey, at }); actual = 'VALID'; } catch (error) { actual = error.code; }
  assert.equal(actual, item.expected, item.id);
  let calls = 0;
  const response = processSignSubtree(text, { name, publicKey: witness.publicKey, at, originKnown: value => value === origin,
    sign: input => { calls++; return sign(null, input, { key: witness.privateKey, context: Buffer.alloc(0) }); } });
  assert.equal(response.status, item.http, item.id);
  assert.equal(calls, item.http === 200 ? 1 : 0, item.id);
  const bytes = Buffer.from(text, 'utf8');
  const entry = { id: item.id, kind: 'zero-tree', rootHex: hex(item.root), request: { utf8Hex: hex(bytes), bytes: bytes.length, sha256: hex(sha(bytes)) },
    expected: item.expected, http: `HTTP_${item.http}`, signerCalls: calls };
  if (item.http === 200) entry.responseUtf8Hex = hex(Buffer.from(response.body, 'utf8'));
  return entry;
});

const vector = {
  schemaVersion: 1,
  maxConsistencyProofHashes: 63,
  consistencyRule: 'RFC 9162 Section 2.1.4.2; tlog-witness v1.1.0 caps consistency proofs at 63 lines',
  emptyTreeRule: 'MTC draft-09 Section 4.4.3 with editor commit 765824546dd7fca5fe784d33d439830e8d5428e5 (#385)',
  zeroTree: { origin, witnessName: name, at, timestamp: Number(timestamp),
    witnessSpkiHex: hex(witness.publicKey.export({ format: 'der', type: 'spki' })), keyHintHex: hex(hint) },
  cases: [...consistency, ...zero],
};
writeFileSync(new URL('../vectors/proof-boundaries.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('proof boundary vectors', [...consistency, ...zero].map(item => `${item.id}:${item.expected}`).join(' '));
