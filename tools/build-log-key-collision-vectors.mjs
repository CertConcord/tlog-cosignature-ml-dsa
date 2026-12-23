import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { parseAddCheckpointRequest, logSignatureStatus, processAddCheckpoint } from '../reference/add-checkpoint.mjs';
import { subtreeInput, verifyCosignature } from '../reference/extension.mjs';

// Two distinct test-only Ed25519 public keys share a four-byte signed-note ID.
const origin = 'collision.example/log';
const spkiHex = [
  '302a300506032b6570032100ce19df6aad6c2e8dce48e21d5fc8567a796ad28bf05a1ffedf89bd813a8e15e8',
  '302a300506032b6570032100bcd335563cd799831799c12d9bf25b54cb2d09e28e469cb78f884b1194ef4211',
];
const body = Buffer.from('636f6c6c6973696f6e2e6578616d706c652f6c6f670a300a3437444551706a38484253612b2f54496d572b354a4365755165526b6d354e4d704a575a473368537546553d0a', 'hex');
const signature = Buffer.from('3da80baecb4437deb27705dcb75d2846d7110d190de1500db412ad38c6ff8bba685e9826c541b597f44a74676c720b5feb4b28764c3920400df4cb9629178606', 'hex');
const sha = value => createHash('sha256').update(value).digest();
const keys = spkiHex.map(hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' }));
const ids = spkiHex.map(hex => sha(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([1]), Buffer.from(hex, 'hex').subarray(-32)])).subarray(0, 4));
assert.equal(ids[0].toString('hex'), '1954fda7');
assert.deepEqual(ids[0], ids[1]);
const verified = keys.map(key => verify(null, body, key, signature));
assert.equal(verified.filter(Boolean).length, 1);
const signerIndex = verified.indexOf(true);
const line = `— ${origin} ${Buffer.concat([ids[0], signature]).toString('base64')}\n`;
const note = Buffer.concat([body, Buffer.from('\n' + line)]);
const request = Buffer.concat([Buffer.from('old 0\n\n'), note]);
assert.equal(request.length, 196);
assert.equal(sha(request).toString('hex'), '343cd15be87ddf8ad6af6fc35683c9a5b12c78c80af928023463c8010c7c01e6');
const checkpoint = parseAddCheckpointRequest(request.toString('utf8')).checkpoint;
const records = keys.map(publicKey => ({ name: origin, publicKey }));
assert.equal(logSignatureStatus(checkpoint, [records[signerIndex]]).status, 'verified');
assert.equal(logSignatureStatus(checkpoint, records).status, 'invalid');
assert.equal(logSignatureStatus(checkpoint, records.toReversed()).status, 'invalid');
const addSourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const addSource = JSON.parse(addSourceBytes);
const liveSourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const liveSource = JSON.parse(liveSourceBytes);
const witness = createPublicKey({ key: Buffer.from(addSource.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const witnessPrivate = createPrivateKey({ key: Buffer.from(liveSource.witness.pkcs8Hex, 'hex'),
  format: 'der', type: 'pkcs8' });
assert.deepEqual(createPublicKey(witnessPrivate).export({ format: 'der', type: 'spki' }),
  witness.export({ format: 'der', type: 'spki' }));
const at = addSource.witness.at;
const witnessName = addSource.witness.name;
const signingInput = subtreeInput({ name: witnessName, origin, start: 0n, end: 0n,
  root: checkpoint.root, timestamp: BigInt(at) });
const destination = new URL('../vectors/log-key-collision.json', import.meta.url);
const previous = existsSync(destination) ? JSON.parse(readFileSync(destination)) : null;
const witnessSignature = previous?.witnessSignatureHex
  ? Buffer.from(previous.witnessSignatureHex, 'hex')
  : sign(null, signingInput, { key: witnessPrivate, context: Buffer.alloc(0) });
assert.equal(witnessSignature.length, 4627);
assert.equal(verifyCosignature({ name: witnessName, origin, start: 0n, end: 0n,
  root: checkpoint.root, timestamp: BigInt(at) }, witnessSignature, witness), true);
let successfulSignCalls = 0;
const successful = processAddCheckpoint(request.toString('utf8'), {
  name: witnessName, publicKey: witness, at,
  logKeys: () => [records[signerIndex]], latest: () => ({ size: 0n, timestamp: 0n }),
  sign(input) { successfulSignCalls++; assert.deepEqual(input, signingInput); return witnessSignature; },
});
assert.equal(successful.status, 200);
assert.equal(successfulSignCalls, 1);
const response = Buffer.from(successful.body, 'utf8');
const monitor = Buffer.from(successful.record.monitorNote, 'utf8');
const cases = [
  { id: 'add-log-key-id-collision-single', keys: [signerIndex], expected: 'VALID', signerCalls: 1 },
  { id: 'add-log-key-id-collision-both', keys: [0, 1], expected: 'HTTP_403', signerCalls: 0 },
  { id: 'add-log-key-id-collision-reversed', keys: [1, 0], expected: 'HTTP_403', signerCalls: 0 },
];
for (const item of cases.filter(value => value.expected === 'HTTP_403')) {
  let signCalls = 0;
  const result = processAddCheckpoint(request.toString('utf8'), {
    name: 'witness.example/response', publicKey: keys[0], at: 1700000000,
    logKeys: () => item.keys.map(index => records[index]), latest: () => ({ size: 0n, timestamp: 0n }),
    sign() { signCalls++; return Buffer.alloc(4627); },
  });
  assert.equal(result.status, 403);
  assert.equal(signCalls, 0);
}
const vector = { schemaVersion: 1, origin, keyIdHex: ids[0].toString('hex'), signerIndex,
  sources: { addCheckpointSha256: sha(addSourceBytes).toString('hex'),
    liveSignerSha256: sha(liveSourceBytes).toString('hex') },
  witness: { name: witnessName, spkiHex: addSource.witness.spkiHex, at },
  spkiHex, bodyHex: body.toString('hex'), signatureHex: signature.toString('hex'),
  noteUtf8Hex: note.toString('hex'), noteBytes: note.length, noteSha256: sha(note).toString('hex'),
  requestUtf8Hex: request.toString('hex'), requestBytes: request.length,
  requestSha256: sha(request).toString('hex'),
  signingInputHex: signingInput.toString('hex'), signingInputBytes: signingInput.length,
  signingInputSha256: sha(signingInput).toString('hex'),
  witnessSignatureHex: witnessSignature.toString('hex'),
  responseUtf8Hex: response.toString('hex'), responseBytes: response.length,
  responseSha256: sha(response).toString('hex'),
  monitorNoteUtf8Hex: monitor.toString('hex'), monitorNoteBytes: monitor.length,
  monitorNoteSha256: sha(monitor).toString('hex'), cases };
writeFileSync(destination,
  `${JSON.stringify(vector, null, 2)}\n`);
