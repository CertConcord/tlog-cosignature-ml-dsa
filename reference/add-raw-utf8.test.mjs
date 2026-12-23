import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpointBytes } from './add-checkpoint.mjs';

const source = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const live = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const vector = JSON.parse(readFileSync(new URL('../vectors/add-raw-utf8.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(source), vector.sourceAddVectorSha256);
assert.equal(sha(live), vector.sourceLiveVectorSha256);
const bytes = item => {
  const value = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(value.length, item.bytes);
  assert.equal(sha(value), item.sha256);
  return value;
};
const wires = Object.fromEntries(Object.entries(vector.wires).map(([name, item]) => [name, bytes(item)]));
const oversized = Buffer.concat([wires.valid, Buffer.alloc(vector.oversized.bytes - wires.valid.length, 0x78)]);
assert.equal(sha(oversized), vector.oversized.sha256);
assert.equal(wires.valid.toString('utf8').includes('\uFFFD'), true);
assert.equal(wires.invalidOrigin.toString('utf8'), wires.valid.toString('utf8'));
assert.equal(wires.invalidKeyName.toString('utf8'), wires.valid.toString('utf8'));
const publicKey = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logPublic = createPublicKey({ key: Buffer.from(vector.log.spkiHex, 'hex'), format: 'der', type: 'spki' });
const successfulResponse = bytes(vector.responses.success);
const signature = Buffer.from(/^— [^ ]+ ([A-Za-z0-9+/=]+)\n$/u.exec(successfulResponse.toString('utf8'))[1], 'base64').subarray(12);

function settings(calls) {
  return { name: vector.witness.name, publicKey, at: vector.witness.at,
    logKeys: origin => origin === vector.origin ? [{ name: origin, publicKey: logPublic }] : null,
    latest: () => ({ size: 0n, timestamp: 0n }),
    sign(message) {
      calls.sign++;
      assert.deepEqual([message.length, sha(message)], [vector.signedInput.bytes, vector.signedInput.sha256]);
      return signature;
    } };
}

function inputFor(item) {
  if (item.id === 'add-raw-utf8-non-byte') return wires.valid.toString('utf8');
  if (item.id === 'add-raw-utf8-non-byte-view') return new Uint16Array([0x646c]);
  if (item.id === 'add-raw-utf8-revoked-proxy') {
    const revoked = Proxy.revocable(wires.valid, {});
    revoked.revoke();
    return revoked.proxy;
  }
  if (item.id === 'add-raw-utf8-shadowed-length') {
    const value = Buffer.from(wires.valid);
    Object.defineProperty(value, 'length', { value: 0 });
    return value;
  }
  if (item.id === 'add-raw-utf8-offset-view') {
    const storage = Buffer.alloc(wires.valid.length + 9, 0x78);
    wires.valid.copy(storage, 5);
    return storage.subarray(5, 5 + wires.valid.length);
  }
  return item.wire === 'oversized' ? oversized : wires[item.wire];
}

for (const item of vector.cases) {
  test(`raw add-checkpoint UTF-8: ${item.id}`, () => {
    const calls = { sign: 0 };
    const options = settings(calls);
    if (item.id === 'add-raw-utf8-invalid-settings') options.sign = undefined;
    if (item.expected.startsWith('ADD_CHECKPOINT_')) {
      assert.throws(() => processAddCheckpointBytes(inputFor(item), options), { code: item.expected });
    } else {
      const result = processAddCheckpointBytes(inputFor(item), options);
      assert.equal(`HTTP_${result.status}`, item.expected);
      assert.deepEqual(Buffer.from(result.body), item.response === 'success' ? successfulResponse : Buffer.alloc(0));
      if (item.response === 'success') assert.equal(result.record.origin, vector.origin);
    }
    assert.equal(calls.sign, item.signerCalls);
  });
}

test('raw byte entry captures local settings once before delegation', () => {
  const calls = { sign: 0 };
  const options = settings(calls);
  let reads = 0;
  Object.defineProperty(options, 'sign', { get() { reads++; return settings(calls).sign; } });
  assert.equal(processAddCheckpointBytes(wires.valid, options).status, 200);
  assert.deepEqual([reads, calls.sign], [1, 1]);
});

test('raw byte entry decodes only the admitted extent of a growing shared view', () => {
  const growth = vector.growth;
  assert.equal(growth.source, 'valid');
  assert.equal(growth.admittedBytes, wires.valid.length);
  assert.equal(growth.initialBackingBytes, wires.valid.length + growth.viewOffset);
  const offset = growth.viewOffset;
  const backing = new SharedArrayBuffer(growth.initialBackingBytes,
    { maxByteLength: growth.maxBackingBytes });
  const view = new Uint8Array(backing, offset);
  view.set(wires.valid);
  const originalDecode = TextDecoder.prototype.decode;
  let decodedExtent;
  const calls = { sign: 0 };
  TextDecoder.prototype.decode = function (input, options) {
    backing.grow(growth.maxBackingBytes);
    new Uint8Array(backing)[offset + wires.valid.length] = Number.parseInt(growth.appendedHex, 16);
    decodedExtent = input.byteLength;
    return originalDecode.call(this, input, options);
  };
  try {
    const result = processAddCheckpointBytes(view, settings(calls));
    assert.equal(result.status, 200);
    assert.deepEqual(Buffer.from(result.body), successfulResponse);
  } finally { TextDecoder.prototype.decode = originalDecode; }
  assert.deepEqual([decodedExtent, view.byteLength, calls.sign], [growth.admittedBytes, growth.grownViewBytes, 1]);
});

test('real POST carries exact valid and malformed bytes into the raw entry', async () => {
  const received = [];
  const calls = { sign: 0 };
  const server = createServer(async (request, response) => {
    assert.deepEqual([request.method, request.url], ['POST', '/add-checkpoint']);
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const wire = Buffer.concat(chunks);
    received.push(wire);
    const result = processAddCheckpointBytes(wire, settings(calls));
    response.writeHead(result.status);
    response.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const sent = [wires.valid, wires.invalidOrigin, wires.invalidKeyName,
      wires.overlong, wires.bom, oversized];
    for (const [index, wire] of sent.entries()) {
      const response = await fetch(`http://127.0.0.1:${server.address().port}/add-checkpoint`,
        { method: 'POST', body: wire });
      assert.equal(response.status, index === 0 ? 200 : 400);
      assert.deepEqual(Buffer.from(await response.arrayBuffer()), index === 0 ? successfulResponse : Buffer.alloc(0));
    }
    assert.equal(received.length, sent.length);
    for (const [index, wire] of sent.entries()) assert.deepEqual(received[index], wire);
    assert.equal(calls.sign, 1);
  } finally { await new Promise(resolve => server.close(resolve)); }
});
