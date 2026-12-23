import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { emptyTreeHash } from './consistency.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-zero-root-storage.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = entry => {
  const bytes = Buffer.from(entry.utf8Hex, 'hex');
  assert.equal(bytes.length, entry.bytes);
  assert.equal(sha(bytes), entry.sha256);
  return bytes;
};
const log = createPublicKey({ key: Buffer.from(vector.log.spkiHex, 'hex'), format: 'der', type: 'spki' });
const witness = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const payload = Buffer.from(raw(vector.responses.success).toString('utf8').trimEnd().split(' ').at(-1), 'base64');
const signature = payload.subarray(12);

test('zero-size checkpoint and previousRoot use an unexposed canonical root', () => {
  const publicOriginal = Buffer.from(emptyTreeHash);
  const canonical = Buffer.from(vector.roots.canonicalHex, 'hex');
  assert.deepEqual(publicOriginal, canonical);
  let signerCalls = 0;
  const settings = {
    name: vector.witness.name, publicKey: witness, at: vector.witness.at,
    logKeys: origin => origin === vector.origin ? [{ name: origin, publicKey: log }] : null,
    latest: () => ({ size: 0n, timestamp: 0n }),
    sign(message) {
      signerCalls++;
      assert.equal(message.length, vector.signedInput.bytes);
      assert.equal(sha(message), vector.signedInput.sha256);
      emptyTreeHash.fill(0xaa);
      return Buffer.from(signature);
    },
  };
  try {
    emptyTreeHash.fill(0);
    const wrong = processAddCheckpoint(raw(vector.wires.wrong).toString('utf8'), settings);
    assert.equal(wrong.status, 422);
    assert.deepEqual(Buffer.from(wrong.body), raw(vector.responses.empty));
    assert.equal(signerCalls, 0);
    const accepted = processAddCheckpoint(raw(vector.wires.canonical).toString('utf8'), settings);
    assert.equal(accepted.status, 200);
    assert.deepEqual(Buffer.from(accepted.body), raw(vector.responses.success));
    assert.equal(signerCalls, 1);
    assert.deepEqual(accepted.record.previousRoot, canonical);
    assert.deepEqual(accepted.record.root, canonical);
    assert.equal(accepted.record.previousRoot.byteOffset, 0);
    assert.equal(accepted.record.previousRoot.buffer.byteLength, 32);
    assert.notEqual(accepted.record.previousRoot.buffer, accepted.record.root.buffer);
    assert.notEqual(accepted.record.previousRoot.buffer, emptyTreeHash.buffer);
    accepted.record.previousRoot.fill(0);
    const again = processAddCheckpoint(raw(vector.wires.canonical).toString('utf8'), settings);
    assert.equal(again.status, 200);
    assert.deepEqual(again.record.previousRoot, canonical);
  } finally {
    publicOriginal.copy(emptyTreeHash);
  }
  assert.deepEqual(emptyTreeHash, canonical);
});
