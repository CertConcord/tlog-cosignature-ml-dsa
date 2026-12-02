import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { monitorPath, processAddCheckpointBytes, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { verifyCosignature } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-signature-snapshot.json', import.meta.url)));
const sourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(sourceBytes), vector.source.sha256);
const bytes = (hex, length, digest) => {
  const value = Buffer.from(hex, 'hex');
  assert.equal(value.length, length);
  assert.equal(sha(value), digest);
  return value;
};
const request = bytes(vector.requestUtf8Hex, vector.requestBytes, vector.requestSha256);
const response = bytes(vector.responseUtf8Hex, vector.responseBytes, vector.responseSha256);
const monitor = bytes(vector.monitorNoteUtf8Hex, vector.monitorNoteBytes, vector.monitorNoteSha256);
const invalidResponse = bytes(vector.invalidResponseUtf8Hex, vector.invalidResponseBytes, vector.invalidResponseSha256);
const validPayload = Buffer.from(response.toString('utf8').trimEnd().split(' ').at(-1), 'base64');
const invalidPayload = Buffer.from(invalidResponse.toString('utf8').trimEnd().split(' ').at(-1), 'base64');
const validSignature = Buffer.from(validPayload.subarray(12));
const invalidSignature = Buffer.alloc(4627);
assert.equal(sha(validSignature), vector.nativeSignatureSha256);
assert.equal(sha(invalidSignature), vector.invalidSignatureSha256);
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const logKey = publicKey(vector.logSpkiHex);
const witnessKey = publicKey(vector.witness.spkiHex);
const context = { name: vector.witness.name, origin: vector.origin, start: 0n,
  end: 7n, root: Buffer.from(vector.rootHex, 'hex'), timestamp: BigInt(vector.witness.at) };

function signed(kind) {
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
    return result;
  }
  const result = Buffer.alloc(1);
  result.valueOf = () => validSignature;
  return result;
}
function settings(kind, calls) {
  return { name: vector.witness.name, publicKey: witnessKey, at: vector.witness.at,
    logKeys: origin => origin === vector.origin ? [{ name: origin, publicKey: logKey }] : null,
    latest: () => ({ size: 0n }), sign() { calls.sign++; return signed(kind); } };
}

test('the frozen response binds the same native signature bytes that verified', () => {
  assert(verifyCosignature(context, validSignature, witnessKey));
  assert(!verifyCosignature(context, invalidPayload.subarray(12), witnessKey));
  assert.deepEqual(invalidPayload.subarray(0, 12), validPayload.subarray(0, 12));
  for (const item of vector.cases) {
    const calls = { sign: 0 };
    if (item.expected === 'HTTP_200') {
      const result = processAddCheckpointBytes(request, settings(item.kind, calls));
      assert.equal(result.status, 200, item.id);
      assert.deepEqual(Buffer.from(result.body), response, item.id);
      assert.deepEqual(Buffer.from(result.record.monitorNote), monitor, item.id);
    } else {
      assert.throws(() => processAddCheckpointBytes(request, settings(item.kind, calls)),
        { code: item.expected }, item.id);
    }
    assert.equal(calls.sign, item.signerCalls, item.id);
  }
});

test('real POST and GET carry the same verified signature despite a shadowed valueOf', async () => {
  const calls = { sign: 0 };
  const received = [];
  let storedNote = null;
  const server = createServer(async (httpRequest, httpResponse) => {
    let result;
    if (httpRequest.method === 'POST') {
      assert.equal(httpRequest.url, '/add-checkpoint');
      const chunks = [];
      for await (const chunk of httpRequest) chunks.push(chunk);
      const wire = Buffer.concat(chunks);
      received.push(wire);
      result = processAddCheckpointBytes(wire, settings('valueOf-shadow', calls));
      storedNote = result.record.monitorNote;
      assert.deepEqual(Buffer.from(storedNote), monitor);
    } else {
      assert.equal(httpRequest.method, 'GET');
      assert.equal(httpRequest.url, `/monitor/${monitorPath(vector.origin)}`);
      result = processMonitorCheckpoint(httpRequest.url.slice('/monitor/'.length),
        () => storedNote);
    }
    httpResponse.writeHead(result.status);
    httpResponse.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const url = `http://127.0.0.1:${server.address().port}/add-checkpoint`;
    const httpResponse = await fetch(url, { method: 'POST', body: request });
    assert.equal(httpResponse.status, 200);
    assert.deepEqual(Buffer.from(await httpResponse.arrayBuffer()), response);
    assert.deepEqual(received, [request]);
    assert.equal(calls.sign, 1);
    const fetched = await getMonitorCheckpoint(`http://127.0.0.1:${server.address().port}/monitor`,
      vector.origin, { name: vector.witness.name, publicKey: witnessKey, at: vector.witness.at },
      [{ name: vector.origin, publicKey: logKey }]);
    assert.equal(fetched.status, 200);
    assert.deepEqual(Buffer.from(fetched.note), monitor);
    assert.equal(calls.sign, 1);
  } finally { await new Promise(resolve => server.close(resolve)); }
});
