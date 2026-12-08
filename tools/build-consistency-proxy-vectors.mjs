import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { leafHash, treeHash, consistencyProof } from './merkle-consistency-tree.mjs';

const sources = JSON.parse(readFileSync(new URL('../sources.json', import.meta.url)));
const rfc = sources.sources.find(item => item.id === 'rfc6962MerkleHash');
assert.equal(rfc.sha256, '08fdf31c10b9f20872a65c027a9fe8cee27280f930120784241a57de744752af');
const leafData = ['consistency-leaf-0', 'consistency-leaf-1'].map(text => Buffer.from(text, 'ascii'));
const leaves = leafData.map(leafHash);
const roots = [treeHash([]), treeHash(leaves.slice(0, 1)), treeHash(leaves)];
const oneToTwo = consistencyProof(1, leaves);
assert.equal(oneToTwo.length, 1);
const entry = (id, oldSize, newSize, proof, inputMode, expected) => ({
  id, oldSize: String(oldSize), newSize: String(newSize),
  oldRootHex: roots[oldSize].toString('hex'), newRootHex: roots[newSize].toString('hex'),
  proofHex: proof.map(value => value.toString('hex')), inputMode, expected,
});
const vector = {
  schemaVersion: 1,
  source: { id: rfc.id, sha256: rfc.sha256 },
  leafDataHex: leafData.map(value => value.toString('hex')),
  cases: [
    entry('ordinary-zero-empty', 0, 0, [], 'none', 'VALID'),
    entry('ordinary-zero-growth', 0, 1, [], 'none', 'VALID'),
    entry('ordinary-one-two', 1, 2, oneToTwo, 'none', 'VALID'),
    entry('ordinary-one-equal', 1, 1, [], 'none', 'VALID'),
    entry('old-root-active-proxy', 0, 0, [], 'oldRootActive', 'INVALID'),
    entry('old-root-revoked-proxy', 0, 0, [], 'oldRootRevoked', 'INVALID'),
    entry('new-root-active-proxy', 0, 0, [], 'newRootActive', 'INVALID'),
    entry('new-root-revoked-proxy', 0, 0, [], 'newRootRevoked', 'INVALID'),
    entry('proof-array-active-proxy', 1, 2, oneToTwo, 'proofArrayActive', 'INVALID'),
    entry('proof-array-revoked-proxy', 1, 2, oneToTwo, 'proofArrayRevoked', 'INVALID'),
    entry('proof-node-active-proxy', 1, 2, oneToTwo, 'proofNodeActive', 'INVALID'),
    entry('proof-node-revoked-proxy', 1, 2, oneToTwo, 'proofNodeRevoked', 'INVALID'),
    entry('proof-array-sparse', 1, 2, oneToTwo, 'sparseProof', 'INVALID'),
    entry('proof-node-getter-once', 1, 2, oneToTwo, 'nodeGetterOnce', 'VALID'),
    entry('proof-array-grows-during-read', 1, 2, oneToTwo, 'proofGrowsDuringRead', 'VALID'),
    entry('proof-array-shrinks-during-read', 1, 2, oneToTwo, 'proofShrinksDuringRead', 'INVALID'),
  ],
};
writeFileSync(new URL('../vectors/consistency-proxy.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n', { encoding: 'utf8' });
