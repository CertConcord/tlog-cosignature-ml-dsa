import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';

const sourceBytes = readFileSync(new URL('../vectors/raw-utf8-request.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const vector = JSON.parse(readFileSync(new URL('../vectors/raw-subtree-adapter.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = item => {
  const bytes = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return bytes;
};
assert.equal(sha(sourceBytes), vector.sourceRawUtf8VectorSha256);
const valid = raw(vector.wires.valid);
const invalid = raw(vector.wires.invalid);
const grown = raw(vector.wires.grown);
const response = Buffer.from(vector.response.asciiHex, 'hex');
assert.deepEqual([response.length, sha(response)], [vector.response.bytes, vector.response.sha256]);
assert.equal(valid.toString('hex'), source.cases.find(item => item.id === 'raw-utf8-valid').bytesHex);
assert.equal(invalid.toString('hex'), source.cases.find(item => item.id === 'raw-utf8-invalid-byte').bytesHex);
assert.equal(response.toString('hex'), source.response.wireAsciiHex);
assert.deepEqual(grown, Buffer.concat([valid, Buffer.from(vector.growth.appendedHex, 'hex')]));
const byCase = id => vector.cases.find(item => item.id === id);
const signature = Buffer.from(response.toString('ascii').trimEnd(), 'base64');
const common = {
  name: vector.witness.name,
  publicKey: createPublicKey({ key: Buffer.from(vector.witness.publicSpkiHex, 'hex'), format: 'der', type: 'spki' }),
  at: vector.witness.at,
};

function settings(calls) {
  return { ...common,
    originKnown(origin) { calls.origin++; assert.equal(origin, vector.witness.origin); return true; },
    sign(message) {
      calls.sign++;
      assert.equal(Buffer.from(message).toString('hex'), vector.witness.signingInputHex);
      return signature;
    } };
}

test('raw subtree adapter captures each callback once', () => {
  const item = byCase('subtree-raw-callback-single-read');
  const calls = { origin: 0, sign: 0 };
  const options = settings(calls);
  let originReads = 0;
  let signReads = 0;
  Object.defineProperty(options, 'originKnown', {
    get() { originReads++; return originReads === 1 ? settings(calls).originKnown : () => false; },
  });
  Object.defineProperty(options, 'sign', {
    get() { signReads++; return settings(calls).sign; },
  });
  const result = processSignSubtreeBytes(valid, options);
  assert.equal(`HTTP_${result.status}`, item.expected);
  assert.deepEqual(Buffer.from(result.body), response);
  assert.deepEqual([originReads, signReads, calls.origin, calls.sign],
    [item.originGetterReads, item.signGetterReads, 1, item.signerCalls]);
});

test('raw subtree adapter keeps the first signing callback selected', () => {
  const item = byCase('subtree-raw-sign-getter-substitution');
  const calls = { origin: 0, sign: 0 };
  const options = settings(calls);
  let signReads = 0;
  Object.defineProperty(options, 'sign', {
    get() {
      signReads++;
      return signReads === 1 ? settings(calls).sign : () => Buffer.alloc(signature.length);
    },
  });
  const result = processSignSubtreeBytes(valid, options);
  assert.equal(`HTTP_${result.status}`, item.expected);
  assert.deepEqual(Buffer.from(result.body), response);
  assert.deepEqual([signReads, calls.origin, calls.sign], [item.signGetterReads, 1, item.signerCalls]);
});

test('raw subtree adapter decodes only an admitted nonzero-offset shared view', () => {
  const item = byCase('subtree-raw-growing-shared-view');
  const { viewOffset: offset, initialBackingBytes, maxBackingBytes } = vector.growth;
  const backing = new SharedArrayBuffer(initialBackingBytes, { maxByteLength: maxBackingBytes });
  const view = new Uint8Array(backing, offset);
  view.set(valid);
  const originalDecode = TextDecoder.prototype.decode;
  let decodedExtent;
  const calls = { origin: 0, sign: 0 };
  TextDecoder.prototype.decode = function (input, options) {
    backing.grow(maxBackingBytes);
    new Uint8Array(backing)[valid.length + offset] = Number.parseInt(vector.growth.appendedHex, 16);
    decodedExtent = input.byteLength;
    return originalDecode.call(this, input, options);
  };
  let result;
  try { result = processSignSubtreeBytes(view, settings(calls)); }
  finally { TextDecoder.prototype.decode = originalDecode; }
  assert.equal(`HTTP_${result.status}`, item.expected);
  assert.deepEqual(Buffer.from(result.body), response);
  assert.deepEqual(Buffer.from(view), grown);
  assert.deepEqual([decodedExtent, view.byteLength, calls.origin, calls.sign],
    [item.decodedBytes, item.grownViewBytes, 1, item.signerCalls]);
});

test('raw subtree adapter keeps input and policy errors separate from HTTP errors', () => {
  const calls = { origin: 0, sign: 0 };
  assert.equal(`HTTP_${processSignSubtreeBytes(invalid, settings(calls)).status}`,
    byCase('subtree-raw-invalid-utf8').expected);
  const oversized = Buffer.alloc(vector.overLimit.bytes, Number.parseInt(vector.overLimit.fillHex, 16));
  assert.equal(sha(oversized), vector.overLimit.sha256);
  assert.equal(`HTTP_${processSignSubtreeBytes(oversized, settings(calls)).status}`,
    byCase('subtree-raw-over-limit').expected);
  assert.throws(() => processSignSubtreeBytes(valid.toString('utf8'), settings(calls)),
    { code: 'SUBTREE_REQUEST_BYTES' });
  assert.throws(() => processSignSubtreeBytes(valid, { ...common }), { code: 'SUBTREE_POLICY' });
  assert.deepEqual(calls, { origin: 0, sign: 0 });
});

test('raw subtree adapter defers other setting getters until after byte admission', () => {
  const calls = { origin: 0, sign: 0 };
  const options = settings(calls);
  Object.defineProperty(options, 'name', { get() { throw new Error('name read before byte admission'); } });
  assert.equal(processSignSubtreeBytes(invalid, options).status, 400);
  assert.throws(() => processSignSubtreeBytes(valid.toString('utf8'), options),
    { code: 'SUBTREE_REQUEST_BYTES' });
  let signReads = 0;
  const missingOrigin = { ...common, originKnown: null,
    get sign() { signReads++; return settings(calls).sign; } };
  assert.throws(() => processSignSubtreeBytes(valid, missingOrigin), { code: 'SUBTREE_POLICY' });
  assert.deepEqual([signReads, calls.origin, calls.sign], [0, 0, 0]);
});

test('decoded-text subtree adapter preserves its original response bytes', () => {
  const calls = { origin: 0, sign: 0 };
  const result = processSignSubtree(valid.toString('utf8'), settings(calls));
  assert.equal(result.status, 200);
  assert.deepEqual(Buffer.from(result.body), response);
  assert.deepEqual(calls, { origin: 1, sign: 1 });
});
