import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sources = JSON.parse(readFileSync(new URL('../sources.json', import.meta.url)));
const rfc = sources.sources.find(item => item.id === 'rfc6962MerkleHash');
assert.equal(rfc.sha256, '08fdf31c10b9f20872a65c027a9fe8cee27280f930120784241a57de744752af');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const empty = digest(Buffer.alloc(0));
const leafData = Buffer.from('78', 'hex');
const leaf = digest(Buffer.concat([Buffer.from([0]), leafData]));
const wrong = Buffer.alloc(32, 0x55).toString('hex');
const entry = (id, oldSize, newSize, oldRootHex, newRootHex, proofHex, expected) =>
  ({ id, oldSize: String(oldSize), newSize: String(newSize), oldRootHex, newRootHex, proofHex, expected });
const vector = {
  schemaVersion: 1,
  source: { id: rfc.id, sha256: rfc.sha256 },
  leafDataHex: leafData.toString('hex'),
  leafHashHex: leaf,
  canonicalEmptyRootHex: empty,
  wrongRootHex: wrong,
  cases: [
    entry('consistency-zero-empty', 0, 0, empty, empty, [], 'VALID'),
    entry('consistency-zero-to-one', 0, 1, empty, leaf, [], 'VALID'),
    entry('consistency-zero-wrong-old-empty', 0, 0, wrong, empty, [], 'INVALID'),
    entry('consistency-zero-wrong-new-empty', 0, 0, empty, wrong, [], 'INVALID'),
    entry('consistency-zero-wrong-old-growth', 0, 1, wrong, leaf, [], 'INVALID'),
    entry('consistency-zero-nonempty-proof', 0, 1, empty, leaf, [leaf], 'INVALID'),
    entry('consistency-zero-unverified-new-root', 0, 1, empty, wrong, [], 'VALID'),
    entry('consistency-one-equal', 1, 1, leaf, leaf, [], 'VALID'),
    entry('consistency-one-mismatched-root', 1, 1, leaf, wrong, [], 'INVALID'),
  ],
};
writeFileSync(new URL('../vectors/consistency-zero-root.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n', 'utf8');
