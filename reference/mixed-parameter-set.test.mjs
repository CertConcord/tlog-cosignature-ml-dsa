import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { mlDsa87KeyID, selectMlDsa87Key, subtreeInput, verifyCosignature } from './extension.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/mixed-parameter-set-checkpoint.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest();
const root = Buffer.from(vector.rootHex, 'hex');
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(BigInt(vector.timestamp));
const context = { name: vector.name, origin: vector.origin, start: 0n, end: 1n, root, timestamp: BigInt(vector.timestamp) };
const key = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const k44 = key(vector.mlDsa44.spkiHex);
const k87 = key(vector.mlDsa87.spkiHex);
const ids = { keyID44: Buffer.from(vector.mlDsa44.keyIDHex, 'hex'), hint87: Buffer.from(vector.mlDsa87.keyHintHex, 'hex') };
const sigs = { sig44: Buffer.from(vector.mlDsa44.signatureHex, 'hex'), sig87: Buffer.from(vector.mlDsa87.signatureHex, 'hex') };
const line = (id, signature) => `— ${vector.name} ${Buffer.concat([id, stamp, signature]).toString('base64')}\n`;
const note = `${vector.origin}\n1\n${root.toString('base64')}\n\n` + line(ids.keyID44, sigs.sig44) + line(ids.hint87, sigs.sig87);
const candidates = [{ name: vector.name, publicKey: k44 }, { name: vector.name, publicKey: k87 }];

test('both cosignatures sign the identical CosignedSubtree bytes', () => {
  assert.equal(sha(Buffer.concat([Buffer.from([0]), Buffer.from(vector.leafAscii, 'ascii')])).toString('hex'), vector.rootHex);
  assert.equal(subtreeInput(context).toString('hex'), vector.signedInputHex);
  assert.equal(k44.asymmetricKeyType, 'ml-dsa-44');
  assert.equal(k87.asymmetricKeyType, 'ml-dsa-87');
  const input = Buffer.from(vector.signedInputHex, 'hex');
  assert.equal(verify(null, input, { key: k44, context: Buffer.alloc(0) }, sigs.sig44), true);
  assert.equal(verify(null, input, { key: k87, context: Buffer.alloc(0) }, sigs.sig87), true);
});

test('ML-DSA-44 key ID follows the pinned C2SP 0x06 construction and the ML-DSA-87 hint stays experimental', () => {
  const raw44 = Buffer.from(vector.mlDsa44.spkiHex, 'hex').subarray(-1312);
  const expected = sha(Buffer.concat([Buffer.from(vector.name + '\n'), Buffer.from([0x06]), raw44])).subarray(0, 4);
  assert.deepEqual(ids.keyID44, expected);
  assert.deepEqual(mlDsa87KeyID(vector.name, k87), ids.hint87);
  assert.notDeepEqual(ids.keyID44, ids.hint87);
});

test('one checkpoint carries both signatures under the same cosigner name', () => {
  assert.equal(Buffer.byteLength(note), vector.note.bytes);
  assert.equal(sha(Buffer.from(note)).toString('hex'), vector.note.sha256);
  const parsed = parseCheckpointEnvelope(note);
  assert.equal(parsed.signatures.length, 2);
  assert.deepEqual(parsed.signatures.map(item => item.name), [vector.name, vector.name]);
  assert.deepEqual(parsed.signatures[0].keyID, ids.keyID44);
  assert.deepEqual(parsed.signatures[1].keyID, ids.hint87);
  for (const id of Object.values(ids)) assert.equal(assertCheckpointLogSignature(note, { name: vector.name, keyID: id }).origin, vector.origin);
  assert.deepEqual(parsed.signatures[0].signature.subarray(8), sigs.sig44);
  assert.deepEqual(parsed.signatures[1].signature.subarray(8), sigs.sig87);
});

const outcome = fn => { try { return fn() ? 'VALID' : 'INVALID_SIGNATURE'; } catch (error) { return error.code; } };
for (const item of vector.cases) {
  test(`mixed parameter sets: ${item.id}`, () => {
    const actual = outcome(() => verifyCosignature(context, sigs[item.signature], selectMlDsa87Key(vector.name, ids[item.keyID], candidates)));
    assert.equal(actual, item.expected);
  });
}
