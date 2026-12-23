import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpoint } from '../reference/add-checkpoint.mjs';

const sourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const frozen = source.cases.find(item => item.id === 'add-first-cosign-0-to-7');
assert(frozen && frozen.status === 200 && frozen.stateSize === 0);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const request = Buffer.from(frozen.wireUtf8Hex, 'hex');
const response = Buffer.from(frozen.responseUtf8Hex, 'hex');
const origin = source.log.origin;
const spki = source.log.ed25519SpkiHex;
const otherSpki = '302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const native = createPublicKey({ key: Buffer.from(spki, 'hex'), format: 'der', type: 'spki' });
const other = createPublicKey({ key: Buffer.from(otherSpki, 'hex'), format: 'der', type: 'spki' });
const witness = createPublicKey({ key: Buffer.from(source.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const signatureLine = /^— ([^ ]+) ([A-Za-z0-9+/=]+)\n$/u.exec(response.toString('utf8'));
assert(signatureLine && signatureLine[1] === source.witness.name);
const fixedSignature = Buffer.from(signatureLine[2], 'base64').subarray(12);
assert.equal(fixedSignature.length, 4627);
const fake = { asymmetricKeyType: 'ed25519', export() { return native.export({ format: 'der', type: 'spki' }); } };
const text = request.toString('utf8');
const logLine = /^— ([^ ]+) ([A-Za-z0-9+/=]+)$/mu.exec(text);
assert(logLine && logLine[1] === origin);
const damaged = Buffer.from(logLine[2], 'base64');
damaged[damaged.length - 1] ^= 1;
const tamperedRequest = Buffer.from(text.replace(logLine[2], damaged.toString('base64')), 'utf8');
assert.equal(tamperedRequest.length, request.length);
const malformedRequest = Buffer.from(text.replace('old 0\n\n', 'old 00\n\n'), 'utf8');
assert.equal(malformedRequest.length, request.length + 1);

const cases = [
  { id: 'add-log-native-valid', policy: 'native', wire: 'request', expected: 'VALID', signerCalls: 1 },
  { id: 'add-log-native-duplicate', policy: 'duplicate', wire: 'request', expected: 'VALID', signerCalls: 1 },
  { id: 'add-log-multiple-keys-old-first', policy: 'multi', wire: 'request', expected: 'VALID', signerCalls: 1 },
  { id: 'add-log-multiple-keys-new-first', policy: 'multiReverse', wire: 'request', expected: 'VALID', signerCalls: 1 },
  { id: 'add-log-shaped-object', policy: 'shaped', wire: 'request', expected: 'ADD_CHECKPOINT_POLICY', signerCalls: 0 },
  { id: 'add-log-revoked-list', policy: 'revoked', wire: 'request', expected: 'ADD_CHECKPOINT_POLICY', signerCalls: 0 },
  { id: 'add-log-empty-list', policy: 'empty', wire: 'request', expected: 'ADD_CHECKPOINT_POLICY', signerCalls: 0 },
  { id: 'add-log-wrong-native-key', policy: 'other', wire: 'request', expected: 'HTTP_403', signerCalls: 0 },
  { id: 'add-log-tampered-signature', policy: 'native', wire: 'tampered', expected: 'HTTP_403', signerCalls: 0 },
  { id: 'add-log-malformed-old-size', policy: 'native', wire: 'malformed', expected: 'HTTP_400', signerCalls: 0 },
  { id: 'add-log-unknown-origin', policy: 'unknown', wire: 'request', expected: 'HTTP_404', signerCalls: 0 },
];
const entry = key => ({ name: origin, publicKey: key });
const policies = {
  native: () => [entry(native)],
  duplicate: () => [entry(native), entry(native)],
  multi: () => [entry(other), entry(native)],
  multiReverse: () => [entry(native), entry(other)],
  shaped: () => [entry(fake)],
  revoked: () => { const value = Proxy.revocable([], {}); value.revoke(); return value.proxy; },
  empty: () => [],
  other: () => [entry(other)],
  unknown: () => null,
};
let positive;
for (const item of cases) {
  let signs = 0;
  const settings = { name: source.witness.name, publicKey: witness, at: source.witness.at,
    logKeys: policies[item.policy], latest: () => ({ size: 0n, timestamp: 0n }),
    sign() { signs++; return fixedSignature; } };
  const wire = ({ request, tampered: tamperedRequest, malformed: malformedRequest })[item.wire].toString('utf8');
  if (item.expected === 'ADD_CHECKPOINT_POLICY') {
    assert.throws(() => processAddCheckpoint(wire, settings), { code: item.expected }, item.id);
  } else {
    const result = processAddCheckpoint(wire, settings);
    assert.equal(item.expected, result.status === 200 ? 'VALID' : `HTTP_${result.status}`, item.id);
    if (result.status === 200) {
      assert.deepEqual(Buffer.from(result.body), response);
      if (!positive) positive = result.record.monitorNote;
      else assert.equal(result.record.monitorNote, positive);
    } else assert.equal(result.body, '');
  }
  assert.equal(signs, item.signerCalls, item.id);
}
const note = Buffer.from(positive, 'utf8');
const vector = { source: { path: 'vectors/add-checkpoint.json', sha256: sha(sourceBytes), caseId: frozen.id },
  origin, witness: { name: source.witness.name, spkiHex: source.witness.spkiHex, at: source.witness.at },
  nativeLogSpkiHex: spki, otherLogSpkiHex: otherSpki, requestUtf8Hex: request.toString('hex'),
  requestBytes: request.length, requestSha256: sha(request),
  tamperedRequestUtf8Hex: tamperedRequest.toString('hex'), tamperedRequestSha256: sha(tamperedRequest),
  malformedRequestUtf8Hex: malformedRequest.toString('hex'), malformedRequestSha256: sha(malformedRequest),
  responseUtf8Hex: response.toString('hex'), responseBytes: response.length, responseSha256: sha(response),
  monitorNoteUtf8Hex: note.toString('hex'), monitorNoteBytes: note.length, monitorNoteSha256: sha(note), cases };
writeFileSync(new URL('../vectors/add-log-key-policy.json', import.meta.url), `${JSON.stringify(vector, null, 2)}\n`);
