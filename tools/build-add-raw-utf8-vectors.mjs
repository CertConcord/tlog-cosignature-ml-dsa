// Freeze raw add-checkpoint carriage using the RFC 8032 test key and the existing witness fixture.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpointBytes } from '../reference/add-checkpoint.mjs';

const addBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const liveBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const add = JSON.parse(addBytes);
const live = JSON.parse(liveBytes);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const origin = 'e\uFFFDample.com';
const logPrivate = createPrivateKey({ key: Buffer.from('302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'), format: 'der', type: 'pkcs8' });
const logPublic = createPublicKey(logPrivate);
const witnessPrivate = createPrivateKey({ key: Buffer.from(live.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
assert.equal(witnessPublic.export({ format: 'der', type: 'spki' }).toString('hex'), add.witness.spkiHex);
const rawLog = logPublic.export({ format: 'der', type: 'spki' }).subarray(-32);
const keyID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([1]), rawLog])).digest().subarray(0, 4);
const body = `${origin}\n7\n${Buffer.from(add.roots['7'], 'hex').toString('base64')}\n`;
const logSignature = sign(null, Buffer.from(body, 'utf8'), logPrivate);
const logLine = `— ${origin} ${Buffer.concat([keyID, logSignature]).toString('base64')}\n`;
const valid = Buffer.from(`old 0\n\n${body}\n${logLine}`, 'utf8');
const replacement = Buffer.from('\uFFFD');
const first = valid.indexOf(replacement), second = valid.indexOf(replacement, first + replacement.length);
assert(first > 0 && second > first);
const replaced = (at, bytes) => Buffer.concat([valid.subarray(0, at), bytes, valid.subarray(at + replacement.length)]);
const invalidOrigin = replaced(first, Buffer.from([0xff]));
const invalidKeyName = replaced(second, Buffer.from([0xff]));
const overlong = replaced(first, Buffer.from([0xc0, 0xaf]));
const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), valid]);
const maxRequestBytes = 1048576;
const oversized = Buffer.concat([valid, Buffer.alloc(maxRequestBytes + 1 - valid.length, 0x78)]);
assert.equal(valid.length, 180);
assert.equal(invalidOrigin.toString('utf8'), valid.toString('utf8'));
assert.equal(invalidKeyName.toString('utf8'), valid.toString('utf8'));

let signedInput;
const settings = {
  name: add.witness.name, publicKey: witnessPublic, at: add.witness.at,
  logKeys: value => value === origin ? [{ name: origin, publicKey: logPublic }] : null,
  latest: () => ({ size: 0n, timestamp: 0n }),
  sign(message) { signedInput = Buffer.from(message); return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); },
};
const accepted = processAddCheckpointBytes(valid, settings);
assert.equal(accepted.status, 200);
const response = Buffer.from(accepted.body);
const wires = { valid: encoded(valid), invalidOrigin: encoded(invalidOrigin), invalidKeyName: encoded(invalidKeyName),
  overlong: encoded(overlong), bom: encoded(bom) };
for (const [label, wire] of Object.entries(wires)) {
  if (label === 'valid') continue;
  const result = processAddCheckpointBytes(Buffer.from(wire.utf8Hex, 'hex'), { ...settings, sign: () => { throw Error('unexpected signer'); } });
  assert.equal(result.status, 400);
}
assert.equal(processAddCheckpointBytes(oversized, settings).status, 400);

const cases = [
  { id: 'add-raw-utf8-valid', wire: 'valid', expected: 'HTTP_200', signerCalls: 1, response: 'success' },
  { id: 'add-raw-utf8-invalid-origin', wire: 'invalidOrigin', expected: 'HTTP_400', signerCalls: 0, response: 'empty' },
  { id: 'add-raw-utf8-invalid-key-name', wire: 'invalidKeyName', expected: 'HTTP_400', signerCalls: 0, response: 'empty' },
  { id: 'add-raw-utf8-overlong', wire: 'overlong', expected: 'HTTP_400', signerCalls: 0, response: 'empty' },
  { id: 'add-raw-utf8-bom', wire: 'bom', expected: 'HTTP_400', signerCalls: 0, response: 'empty' },
  { id: 'add-raw-utf8-over-limit', wire: 'oversized', expected: 'HTTP_400', signerCalls: 0, response: 'empty' },
  { id: 'add-raw-utf8-non-byte', wire: null, expected: 'ADD_CHECKPOINT_REQUEST_BYTES', signerCalls: 0, response: null },
  { id: 'add-raw-utf8-non-byte-view', wire: null, expected: 'ADD_CHECKPOINT_REQUEST_BYTES', signerCalls: 0, response: null },
  { id: 'add-raw-utf8-revoked-proxy', wire: null, expected: 'ADD_CHECKPOINT_REQUEST_BYTES', signerCalls: 0, response: null },
  { id: 'add-raw-utf8-shadowed-length', wire: 'valid', expected: 'HTTP_200', signerCalls: 1, response: 'success' },
  { id: 'add-raw-utf8-offset-view', wire: 'valid', expected: 'HTTP_200', signerCalls: 1, response: 'success' },
  { id: 'add-raw-utf8-growing-shared-view', wire: 'valid', expected: 'HTTP_200', signerCalls: 1, response: 'success' },
  { id: 'add-raw-utf8-invalid-settings', wire: 'valid', expected: 'ADD_CHECKPOINT_POLICY', signerCalls: 0, response: null },
];
const vector = {
  schemaVersion: 1, wireProfile: add.wireProfile, sourceAddVectorSha256: sha(addBytes),
  sourceLiveVectorSha256: sha(liveBytes), origin, witness: add.witness,
  log: { spkiHex: logPublic.export({ format: 'der', type: 'spki' }).toString('hex'),
    keyIDHex: keyID.toString('hex'), signatureHex: logSignature.toString('hex') },
  checkpointRootHex: add.roots['7'], signedInput: { bytes: signedInput.length, sha256: sha(signedInput) },
  wires, oversized: { prefix: 'valid', suffixAscii: 'x', bytes: oversized.length, sha256: sha(oversized) },
  growth: { source: 'valid', viewOffset: 5, initialBackingBytes: valid.length + 5,
    maxBackingBytes: valid.length + 6, admittedBytes: valid.length, grownViewBytes: valid.length + 1,
    appendedHex: 'ff' },
  responses: { success: encoded(response), empty: encoded(Buffer.alloc(0)) },
  cases,
};
writeFileSync(new URL('../vectors/add-raw-utf8.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
