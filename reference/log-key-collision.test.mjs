import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { logSignatureStatus, parseAddCheckpointRequest, processAddCheckpoint,
  processAddCheckpointBytes } from './add-checkpoint.mjs';
import { verifyCosignature } from './extension.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/log-key-collision.json', import.meta.url)));
const sha = value => createHash('sha256').update(value).digest();
const body = Buffer.from(vector.bodyHex, 'hex');
const signature = Buffer.from(vector.signatureHex, 'hex');
const note = Buffer.from(vector.noteUtf8Hex, 'hex');
const request = Buffer.from(vector.requestUtf8Hex, 'hex');
const response = Buffer.from(vector.responseUtf8Hex, 'hex');
const monitorNote = Buffer.from(vector.monitorNoteUtf8Hex, 'hex');
const signingInput = Buffer.from(vector.signingInputHex, 'hex');
const witnessSignature = Buffer.from(vector.witnessSignatureHex, 'hex');
assert.equal(sha(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url))).toString('hex'),
  vector.sources.addCheckpointSha256);
assert.equal(sha(readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url))).toString('hex'),
  vector.sources.liveSignerSha256);
assert.equal(note.length, vector.noteBytes);
assert.equal(sha(note).toString('hex'), vector.noteSha256);
assert.equal(request.length, vector.requestBytes);
assert.equal(sha(request).toString('hex'), vector.requestSha256);
assert.deepEqual(request, Buffer.concat([Buffer.from('old 0\n\n'), note]));
assert.equal(response.length, vector.responseBytes);
assert.equal(sha(response).toString('hex'), vector.responseSha256);
assert.equal(monitorNote.length, vector.monitorNoteBytes);
assert.equal(sha(monitorNote).toString('hex'), vector.monitorNoteSha256);
assert.equal(signingInput.length, vector.signingInputBytes);
assert.equal(sha(signingInput).toString('hex'), vector.signingInputSha256);
const id = Buffer.from(vector.keyIdHex, 'hex');
const keys = vector.spkiHex.map(hex => createPublicKey({ key: Buffer.from(hex, 'hex'),
  format: 'der', type: 'spki' }));
const records = keys.map(publicKey => ({ name: vector.origin, publicKey }));
const verified = keys.map(key => verify(null, body, key, signature));
assert.deepEqual(verified, vector.spkiHex.map((_, index) => index === vector.signerIndex));
for (const hex of vector.spkiHex) {
  const spki = Buffer.from(hex, 'hex');
  assert.deepEqual(sha(Buffer.concat([Buffer.from(vector.origin + '\n'), Buffer.from([1]),
    spki.subarray(-32)])).subarray(0, 4), id);
}
const checkpoint = parseAddCheckpointRequest(request.toString('utf8')).checkpoint;
const witness = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'),
  format: 'der', type: 'spki' });
assert.equal(verifyCosignature({ name: vector.witness.name, origin: vector.origin,
  start: 0n, end: 0n, root: checkpoint.root, timestamp: BigInt(vector.witness.at) },
  witnessSignature, witness), true);

for (const item of vector.cases) {
  test(`log key-ID collision: ${item.id}`, () => {
    const selected = item.keys.map(index => records[index]);
    if (item.expected === 'VALID') {
      const result = logSignatureStatus(checkpoint, selected);
      assert.equal(result.status, 'verified');
      assert.equal(result.lines.length, 1);
    } else {
      assert.equal(logSignatureStatus(checkpoint, selected).status, 'invalid');
    }
    for (const [entry, input] of [[processAddCheckpoint, request.toString('utf8')],
      [processAddCheckpointBytes, request]]) {
      let signCalls = 0;
      const result = entry(input, { name: vector.witness.name, publicKey: witness,
        at: vector.witness.at, logKeys: () => selected, latest: () => ({ size: 0n, timestamp: 0n }),
        sign(bytes) { signCalls++; assert.deepEqual(bytes, signingInput); return witnessSignature; } });
      assert.equal(result.status === 200 ? 'VALID' : `HTTP_${result.status}`, item.expected);
      assert.deepEqual(Buffer.from(result.body), item.expected === 'VALID' ? response : Buffer.alloc(0));
      if (item.expected === 'VALID') assert.deepEqual(Buffer.from(result.record.monitorNote), monitorNote);
      assert.equal(signCalls, item.signerCalls);
    }
  });
}
