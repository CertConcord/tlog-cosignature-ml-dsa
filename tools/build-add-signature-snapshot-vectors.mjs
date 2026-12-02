// Freeze exact add-checkpoint bytes when a signer Buffer shadows valueOf.
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpointBytes } from '../reference/add-checkpoint.mjs';
import { verifyCosignature } from '../reference/extension.mjs';

const sourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const frozen = source.cases.find(item => item.id === 'add-first-cosign-0-to-7');
assert(frozen && frozen.status === 200);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const request = Buffer.from(frozen.wireUtf8Hex, 'hex');
const response = Buffer.from(frozen.responseUtf8Hex, 'hex');
const payload = Buffer.from(response.toString('utf8').trimEnd().split(' ').at(-1), 'base64');
const validSignature = Buffer.from(payload.subarray(12));
assert.equal(validSignature.length, 4627);
const invalidSignature = Buffer.alloc(4627);
const invalidResponse = Buffer.from(`— ${source.witness.name} ${Buffer.concat([payload.subarray(0, 12), invalidSignature]).toString('base64')}\n`);
assert.equal(invalidResponse.length, response.length);
const publicKey = spkiHex => createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
const log = publicKey(source.log.ed25519SpkiHex);
const witness = publicKey(source.witness.spkiHex);
const context = { name: source.witness.name, origin: source.log.origin, start: 0n,
  end: 7n, root: Buffer.from(source.roots['7'], 'hex'), timestamp: BigInt(source.witness.at) };
assert(verifyCosignature(context, validSignature, witness));
assert(!verifyCosignature(context, invalidSignature, witness));

function signingResult(kind) {
  if (kind === 'ordinary') return Buffer.from(validSignature);
  if (kind === 'valueOf-shadow') {
    const result = Buffer.from(validSignature);
    result.valueOf = () => invalidSignature;
    assert.deepEqual(Buffer.from(result), invalidSignature);
    return result;
  }
  if (kind === 'invalid-native') {
    const result = Buffer.from(invalidSignature);
    result.valueOf = () => validSignature;
    assert.deepEqual(Buffer.from(result), validSignature);
    return result;
  }
  if (kind === 'short-native') {
    const result = Buffer.alloc(1);
    result.valueOf = () => validSignature;
    return result;
  }
  throw new Error('unknown signing result');
}

const cases = [
  { id: 'add-signature-ordinary', kind: 'ordinary', expected: 'HTTP_200', signerCalls: 1 },
  { id: 'add-signature-valueof-shadow', kind: 'valueOf-shadow', expected: 'HTTP_200', signerCalls: 1 },
  { id: 'add-signature-invalid-native', kind: 'invalid-native', expected: 'ADD_CHECKPOINT_SIGNER_SIGNATURE', signerCalls: 1 },
  { id: 'add-signature-short-native', kind: 'short-native', expected: 'ADD_CHECKPOINT_SIGNER_SIGNATURE', signerCalls: 1 },
];
let monitor;
for (const item of cases) {
  let calls = 0;
  const settings = { name: source.witness.name, publicKey: witness, at: source.witness.at,
    logKeys: origin => origin === source.log.origin ? [{ name: origin, publicKey: log }] : null,
    latest: () => ({ size: 0n }), sign() { calls++; return signingResult(item.kind); } };
  if (item.expected === 'HTTP_200') {
    const result = processAddCheckpointBytes(request, settings);
    assert.equal(result.status, 200);
    assert.deepEqual(Buffer.from(result.body), response);
    if (monitor === undefined) monitor = Buffer.from(result.record.monitorNote);
    else assert.deepEqual(Buffer.from(result.record.monitorNote), monitor);
  } else assert.throws(() => processAddCheckpointBytes(request, settings), { code: item.expected });
  assert.equal(calls, item.signerCalls);
}

const vector = { schemaVersion: 1, source: { path: 'vectors/add-checkpoint.json', sha256: sha(sourceBytes), caseId: frozen.id },
  origin: source.log.origin, logSpkiHex: source.log.ed25519SpkiHex,
  witness: { name: source.witness.name, spkiHex: source.witness.spkiHex, at: source.witness.at },
  rootHex: source.roots['7'], requestUtf8Hex: request.toString('hex'), requestBytes: request.length,
  requestSha256: sha(request), responseUtf8Hex: response.toString('hex'), responseBytes: response.length,
  responseSha256: sha(response), monitorNoteUtf8Hex: monitor.toString('hex'), monitorNoteBytes: monitor.length,
  monitorNoteSha256: sha(monitor), invalidResponseUtf8Hex: invalidResponse.toString('hex'),
  invalidResponseBytes: invalidResponse.length, invalidResponseSha256: sha(invalidResponse),
  nativeSignatureSha256: sha(validSignature), invalidSignatureSha256: sha(invalidSignature), cases };
writeFileSync(new URL('../vectors/add-signature-snapshot.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('add signature snapshot vectors', cases.map(item => item.id + ':' + item.expected).join(' '));
