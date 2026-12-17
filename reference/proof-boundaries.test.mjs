import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { maxConsistencyProofHashes, verifyConsistency } from './consistency.mjs';
import { mlDsa87KeyID } from './extension.mjs';
import { processSignSubtree } from './http.mjs';
import { verifySubtreeRequest } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/proof-boundaries.json', import.meta.url)));
const consistency = vector.cases.filter(item => item.kind === 'consistency');
const zeroCases = vector.cases.filter(item => item.kind === 'zero-tree');
assert.equal(consistency.length + zeroCases.length, vector.cases.length);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const buffer = value => Buffer.from(value, 'hex');

test('the helper keeps the tlog-witness 63-line limit', () => {
  assert.equal(maxConsistencyProofHashes, vector.maxConsistencyProofHashes);
  assert.deepEqual(consistency.map(item => item.proofHex.length), [63, 64]);
});

for (const item of consistency) {
  test(`consistency boundary: ${item.id}`, () => {
    const result = verifyConsistency(BigInt(item.oldSize), BigInt(item.newSize), buffer(item.oldRootHex),
      buffer(item.newRootHex), item.proofHex.map(buffer));
    assert.equal(result ? 'VALID' : 'INVALID', item.expected);
  });
}

const zero = vector.zeroTree;
const witness = { name: zero.witnessName, at: zero.at,
  publicKey: createPublicKey({ key: buffer(zero.witnessSpkiHex), format: 'der', type: 'spki' }) };
assert.equal(mlDsa87KeyID(zero.witnessName, witness.publicKey).toString('hex'), zero.keyHintHex);
for (const item of zeroCases) {
  test(`zero-size tree root: ${item.id}`, () => {
    const bytes = buffer(item.request.utf8Hex);
    assert.equal(bytes.length, item.request.bytes);
    assert.equal(sha(bytes), item.request.sha256);
    const text = bytes.toString('utf8');
    let actual;
    try { verifySubtreeRequest(text, witness); actual = 'VALID'; } catch (error) { actual = error.code; }
    assert.equal(actual, item.expected);
    let calls = 0;
    const stored = item.responseUtf8Hex && Buffer.from(Buffer.from(item.responseUtf8Hex, 'hex').toString('ascii').trimEnd(), 'base64');
    const response = processSignSubtree(text, { ...witness, originKnown: value => value === zero.origin,
      sign: () => { calls++; return stored; } });
    assert.equal(`HTTP_${response.status}`, item.http);
    assert.equal(calls, item.signerCalls);
    if (response.status === 200) assert.equal(Buffer.from(response.body, 'utf8').toString('hex'), item.responseUtf8Hex);
    else assert.equal(response.body, '');
  });
}
