import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/checkpoint-signature-count.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const root = Buffer.from(vector.rootHex, 'hex');
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(BigInt(vector.timestamp));
const body = Buffer.from(vector.bodyUtf8Hex, 'hex').toString('utf8');
const witnesses = vector.witnesses.map(item => ({
  ...item,
  publicKey: createPublicKey({ key: Buffer.from(item.spkiHex, 'hex'), format: 'der', type: 'spki' }),
  hint: Buffer.from(item.keyHintHex, 'hex'),
  signature: Buffer.from(item.signatureHex, 'hex'),
}));
const signed = witnesses.map(item =>
  `— ${item.name} ${Buffer.concat([item.hint, stamp, item.signature]).toString('base64')}\n`).join('');
const filler = count => Array.from({ length: count },
  (_, index) => `— ${vector.filler.namePrefix}${index} ${vector.filler.payloadBase64}\n`).join('');
const notes = {
  'envelope-16-mldsa87-cosignatures': body + signed,
  'envelope-64-signature-lines': body + signed + filler(48),
  'envelope-65-signature-lines': body + signed + filler(49),
  'envelope-10000-signature-lines': body + filler(10000),
};

test('frozen checkpoint carries 16 independent ML-DSA-87 cosignatures', () => {
  assert.equal(sha(Buffer.concat([Buffer.from([0]), Buffer.from(vector.leafAscii, 'ascii')])), vector.rootHex);
  assert.equal(body, `${vector.origin}\n1\n${root.toString('base64')}\n\n`);
  assert.equal(witnesses.length, vector.minimumRequiredBySignedNote);
  for (const item of witnesses) {
    const context = { name: item.name, origin: vector.origin, start: 0n, end: 1n, root, timestamp: BigInt(vector.timestamp) };
    assert.equal(subtreeInput(context).toString('hex'), item.signedInputHex);
    assert.equal(mlDsa87KeyID(item.name, item.publicKey).toString('hex'), item.keyHintHex);
    assert.equal(verifyCosignature(context, item.signature, item.publicKey), true);
  }
});

for (const item of vector.cases) {
  test(`checkpoint signature count: ${item.id}`, () => {
    const note = notes[item.id];
    assert.equal(Buffer.byteLength(note), item.noteBytes);
    assert.equal(sha(Buffer.from(note)), item.noteSha256);
    const original = Buffer.from;
    let decodes = 0;
    Buffer.from = function (...args) { if (args[1] === 'base64') decodes++; return original.apply(Buffer, args); };
    let parsed;
    try {
      if (item.expected === 'VALID') parsed = parseCheckpointEnvelope(note);
      else assert.throws(() => parseCheckpointEnvelope(note), { code: item.expected });
    } finally {
      Buffer.from = original;
    }
    assert.equal(decodes, item.base64Decodes);
    if (item.expected === 'VALID') {
      assert.equal(parsed.signatures.length, item.signatureLineCount);
      assert.equal(parsed.origin, vector.origin);
    } else {
      assert.throws(() => assertCheckpointLogSignature(note, { name: witnesses[0].name, keyID: witnesses[0].hint }),
        { code: item.expected });
    }
  });
}

test('each admitted cosigner is found and verifies inside the 16-signature envelope', () => {
  const note = notes['envelope-16-mldsa87-cosignatures'];
  const parsed = parseCheckpointEnvelope(note);
  for (const [index, item] of witnesses.entries()) {
    assert.equal(parsed.signatures[index].name, item.name);
    assert.deepEqual(parsed.signatures[index].keyID, item.hint);
    assert.equal(assertCheckpointLogSignature(note, { name: item.name, keyID: item.hint }).origin, vector.origin);
    const context = { name: item.name, origin: vector.origin, start: 0n, end: 1n, root, timestamp: BigInt(vector.timestamp) };
    assert.equal(verifyCosignature(context, parsed.signatures[index].signature.subarray(8), item.publicKey), true);
  }
});
