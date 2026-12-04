import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyConsistency } from './consistency.mjs';

const raw = readFileSync(new URL('../vectors/consistency-proxy.json', import.meta.url));
const vector = JSON.parse(raw);
const wrapped = (value, revoked) => {
  const pair = Proxy.revocable(value, {});
  if (revoked) pair.revoke();
  return pair.proxy;
};

test('consistency input vector is LF and has paired ordinary and guarded inputs', () => {
  assert(raw.subarray(-1).equals(Buffer.from('\n')) && !raw.includes(13));
  assert.equal(vector.cases.length, 14);
  for (const item of vector.cases) {
    assert.equal(Buffer.from(item.oldRootHex, 'hex').length, 32);
    assert.equal(Buffer.from(item.newRootHex, 'hex').length, 32);
    assert(item.proofHex.every(value => Buffer.from(value, 'hex').length === 32));
  }
});

for (const item of vector.cases) test('consistency input: ' + item.id, () => {
  let oldRoot = Buffer.from(item.oldRootHex, 'hex');
  let newRoot = Buffer.from(item.newRootHex, 'hex');
  let proof = item.proofHex.map(value => Buffer.from(value, 'hex'));
  let nodeReads = 0;
  switch (item.inputMode) {
    case 'oldRootActive': oldRoot = wrapped(oldRoot, false); break;
    case 'oldRootRevoked': oldRoot = wrapped(oldRoot, true); break;
    case 'newRootActive': newRoot = wrapped(newRoot, false); break;
    case 'newRootRevoked': newRoot = wrapped(newRoot, true); break;
    case 'proofArrayActive': proof = wrapped(proof, false); break;
    case 'proofArrayRevoked': proof = wrapped(proof, true); break;
    case 'proofNodeActive': proof[0] = wrapped(proof[0], false); break;
    case 'proofNodeRevoked': proof[0] = wrapped(proof[0], true); break;
    case 'sparseProof': proof = Array(proof.length); break;
    case 'nodeGetterOnce': {
      const admitted = proof[0];
      Object.defineProperty(proof, 0, { get() {
        nodeReads++;
        return nodeReads === 1 ? admitted : Buffer.alloc(32);
      }});
      break;
    }
    case 'none': break;
    default: assert.fail('unrecognized input mode');
  }
  assert.equal(verifyConsistency(BigInt(item.oldSize), BigInt(item.newSize), oldRoot, newRoot, proof),
    item.expected === 'VALID');
  if (item.inputMode === 'nodeGetterOnce') assert.equal(nodeReads, 1);
});
