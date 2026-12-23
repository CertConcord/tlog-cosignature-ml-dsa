import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { emptyTreeHash, verifyConsistency } from './consistency.mjs';

const raw = readFileSync(new URL('../vectors/consistency-zero-root.json', import.meta.url));
const vector = JSON.parse(raw);
const bytes = value => Buffer.from(value, 'hex');
const verify = item => verifyConsistency(BigInt(item.oldSize), BigInt(item.newSize),
  bytes(item.oldRootHex), bytes(item.newRootHex), item.proofHex.map(bytes));

test('zero-root vector fixes the RFC 6962 empty and single-leaf hashes', () => {
  assert(raw.subarray(raw.length - 1).equals(Buffer.from('\n')) && !raw.includes(13));
  const empty = createHash('sha256').digest();
  const leaf = createHash('sha256').update(Buffer.concat([Buffer.from([0]), bytes(vector.leafDataHex)])).digest();
  assert.equal(vector.source.id, 'rfc6962MerkleHash');
  assert.deepEqual(empty, bytes(vector.canonicalEmptyRootHex));
  assert.deepEqual(leaf, bytes(vector.leafHashHex));
  assert.deepEqual(emptyTreeHash, empty);
  assert.equal(bytes(vector.wrongRootHex).length, 32);
  assert.equal(vector.cases.length, 9);
});

for (const item of vector.cases) test('zero-root consistency: ' + item.id, () => {
  assert.equal(verify(item), item.expected === 'VALID');
});

test('mutating the exported reference hash cannot change verification', () => {
  const saved = Buffer.from(emptyTreeHash);
  try {
    emptyTreeHash.fill(0x55);
    assert.equal(verify(vector.cases.find(item => item.id === 'consistency-zero-empty')), true);
    assert.equal(verify(vector.cases.find(item => item.id === 'consistency-zero-wrong-old-growth')), false);
    assert.equal(verify(vector.cases.find(item => item.id === 'consistency-zero-wrong-new-empty')), false);
  } finally {
    saved.copy(emptyTreeHash);
  }
});

test('root instance equality methods cannot change zero-root results or later calls', () => {
  const canonical = bytes(vector.canonicalEmptyRootHex);
  const wrong = bytes(vector.wrongRootHex);
  let equalityCalls = 0;
  Object.defineProperty(canonical, 'equals', {value() {equalityCalls++; throw new Error('instance method called');}});
  Object.defineProperty(wrong, 'equals', {value() {equalityCalls++; return true;}});
  assert.equal(verifyConsistency(0n, 0n, canonical, canonical, []), true);
  assert.equal(verifyConsistency(0n, 0n, wrong, canonical, []), false);
  assert.equal(verifyConsistency(0n, 0n, canonical, wrong, []), false);
  assert.equal(verifyConsistency(0n, 1n, wrong, bytes(vector.leafHashHex), []), false);
  assert.equal(equalityCalls, 0);
  assert.equal(verify(vector.cases.find(item => item.id === 'consistency-zero-empty')), true);
  assert.equal(verify(vector.cases.find(item => item.id === 'consistency-zero-wrong-old-growth')), false);
});
