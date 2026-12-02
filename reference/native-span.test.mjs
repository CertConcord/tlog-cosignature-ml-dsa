import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { selectMlDsa87Key, subtreeInput, verifyCosignature } from './extension.mjs';
import { assertCheckpointLogSignature, encodeSubtreeRequest, encodeSubtreeResponse, parseSubtreeRequest } from './transport.mjs';

const json = path => JSON.parse(readFileSync(new URL('../vectors/' + path, import.meta.url)));
const vectors = json('native-span.json');
const prefix = json('prefix.json');
const proof = json('proof-buffer.json');
const log = json('log-key-id-buffer.json');
const response = json('response-buffer.json');
const sha = value => createHash('sha256').update(value).digest('hex');
const key = createPublicKey({ key: Buffer.from(prefix.spki, 'hex'), format: 'der', type: 'spki' });
const request = parseSubtreeRequest(Buffer.from(proof.wires.one.hex, 'hex').toString());
const context = { ...prefix.context, root: Buffer.from(prefix.context.root, 'hex') };
const entries = new Map(vectors.entries.map(entry => [entry.id, entry]));

function evaluate(id, source) {
  switch (id) {
    case 'key-hint': {
      const selected = selectMlDsa87Key(prefix.context.name, source, [{ name: prefix.context.name, publicKey: key }]);
      return { kind: 'SPKI_SELECTED', bytes: selected.export({ format: 'der', type: 'spki' }) };
    }
    case 'context-root': return { kind: 'INPUT', bytes: subtreeInput({ ...context, root: source }) };
    case 'signature-verify': return { kind: verifyCosignature(context, source, key) ? 'VERIFIED' : 'INVALID' };
    case 'request-root': return { kind: 'REQUEST', bytes: Buffer.from(encodeSubtreeRequest({ ...request, root: source })) };
    case 'request-proof': return { kind: 'REQUEST', bytes: Buffer.from(encodeSubtreeRequest({ ...request, proof: [source] })) };
    case 'checkpoint-key-id': {
      const checkpoint = assertCheckpointLogSignature(log.checkpointWire, { name: log.logName, keyID: source });
      return { kind: 'CHECKPOINT', bytes: Buffer.from(checkpoint.note) };
    }
    case 'response-signature': return { kind: 'RESPONSE', bytes: Buffer.from(encodeSubtreeResponse(source)) };
    default: throw new Error(id);
  }
}

function replay(item) {
  const entry = entries.get(item.entry);
  assert(entry);
  const originalBytes = Buffer.from(entry.sourceHex, 'hex');
  assert.equal(originalBytes.length, entry.sourceBytes);
  assert.equal(sha(originalBytes), entry.sourceSha256);
  const mutable = item.change !== 'stable';
  const grows = item.change === 'grow';
  const backing = mutable ? grows ?
    new SharedArrayBuffer(originalBytes.length + 1, { maxByteLength: originalBytes.length + 2 }) :
    new ArrayBuffer(originalBytes.length + 1, { maxByteLength: originalBytes.length + 2 }) :
    new ArrayBuffer(originalBytes.length + 1);
  const source = Buffer.from(backing, 1);
  source.set(originalBytes);
  const originalAlloc = Buffer.alloc;
  const targetOccurrence = item.entry === 'request-proof' ? 2 : 1;
  let seen = 0;
  let changes = 0;
  if (mutable) Buffer.alloc = function(size, ...args) {
    const result = Reflect.apply(originalAlloc, Buffer, [size, ...args]);
    if (size === originalBytes.length && ++seen === targetOccurrence) {
      if (grows) backing.grow(originalBytes.length + 2);
      else backing.resize(originalBytes.length);
      changes++;
    }
    return result;
  };
  let outcome;
  try {
    if (item.expected === 'VALID' || item.expected === 'INVALID') outcome = evaluate(item.entry, source);
    else assert.throws(() => evaluate(item.entry, source), { code: item.expected });
  } finally { Buffer.alloc = originalAlloc; }
  assert.equal(changes, mutable ? 1 : 0);
  assert.equal(source.byteLength, item.sourceBytesAfter);
  if (item.expected === 'VALID') {
    assert.equal(outcome.kind, item.output);
    if (outcome.bytes) {
      if (entry.outputBytes) assert.equal(outcome.bytes.length, entry.outputBytes);
      assert.equal(sha(outcome.bytes), entry.outputSha256);
    }
  } else if (item.expected === 'INVALID') assert.equal(outcome.kind, 'INVALID');
}

test('native-span sources and original wires are fixed', () => {
  for (const [path, expected] of Object.entries(vectors.sources))
    assert.equal(sha(readFileSync(new URL('../' + path, import.meta.url))), expected);
  assert.equal(Buffer.from(prefix.input, 'hex').length, 103);
  assert.equal(sha(Buffer.from(prefix.input, 'hex')), entries.get('context-root').outputSha256);
  assert.equal(sha(Buffer.from(proof.wires.one.hex, 'hex')), entries.get('request-root').outputSha256);
  assert.equal(sha(Buffer.from(log.checkpointWire)), entries.get('checkpoint-key-id').outputSha256);
  assert.equal(sha(Buffer.from(response.wires.valid.hex, 'hex')), entries.get('response-signature').outputSha256);
});

for (const item of vectors.cases) test(item.id, () => replay(item));
