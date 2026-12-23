import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-log-key-policy.json', import.meta.url)));
const source = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(source), vector.source.sha256);
const bytes = (hex, length, digest) => {
  const value = Buffer.from(hex, 'hex');
  if (length !== undefined) assert.equal(value.length, length);
  assert.equal(sha(value), digest);
  return value;
};
const request = bytes(vector.requestUtf8Hex, vector.requestBytes, vector.requestSha256);
const tampered = bytes(vector.tamperedRequestUtf8Hex, vector.requestBytes, vector.tamperedRequestSha256);
const malformed = bytes(vector.malformedRequestUtf8Hex, vector.requestBytes + 1, vector.malformedRequestSha256);
const response = bytes(vector.responseUtf8Hex, vector.responseBytes, vector.responseSha256);
const monitorNote = bytes(vector.monitorNoteUtf8Hex, vector.monitorNoteBytes, vector.monitorNoteSha256);
const key = spkiHex => createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
const native = key(vector.nativeLogSpkiHex);
const other = key(vector.otherLogSpkiHex);
const witness = key(vector.witness.spkiHex);
const signature = Buffer.from(/^— [^ ]+ ([A-Za-z0-9+/=]+)\n$/u.exec(response.toString('utf8'))[1], 'base64').subarray(12);
const entry = publicKey => ({ name: vector.origin, publicKey });
const shaped = { asymmetricKeyType: 'ed25519', export() { return native.export({ format: 'der', type: 'spki' }); } };
const policies = {
  native: () => [entry(native)], duplicate: () => [entry(native), entry(native)],
  multi: () => [entry(other), entry(native)], multiReverse: () => [entry(native), entry(other)],
  shaped: () => [entry(shaped)], other: () => [entry(other)], empty: () => [], unknown: () => null,
  revoked: () => { const value = Proxy.revocable([], {}); value.revoke(); return value.proxy; },
};
function settings(kind, calls) {
  return { name: vector.witness.name, publicKey: witness, at: vector.witness.at,
    logKeys: policies[kind], latest: () => ({ size: 0n, timestamp: 0n }),
    sign() { calls.sign++; return signature; } };
}

for (const item of vector.cases) {
  test(`add-checkpoint native log key policy: ${item.id}`, () => {
    const calls = { sign: 0 };
    const wire = ({ request, tampered, malformed })[item.wire].toString('utf8');
    if (item.expected === 'ADD_CHECKPOINT_POLICY') {
      assert.throws(() => processAddCheckpoint(wire, settings(item.policy, calls)), { code: item.expected });
    } else {
      const result = processAddCheckpoint(wire, settings(item.policy, calls));
      assert.equal(item.expected, result.status === 200 ? 'VALID' : `HTTP_${result.status}`);
      assert.deepEqual(Buffer.from(result.body), result.status === 200 ? response : Buffer.alloc(0));
      if (result.status === 200) assert.deepEqual(Buffer.from(result.record.monitorNote), monitorNote);
    }
    assert.equal(calls.sign, item.signerCalls);
  });
}

test('real add-checkpoint POST preserves the accepted and rejected wire bytes', async () => {
  for (const [policy, expectedStatus] of [['native', 200], ['other', 403]]) {
    const received = [];
    const calls = { sign: 0 };
    const server = createServer(async (httpRequest, httpResponse) => {
      assert.equal(httpRequest.method, 'POST');
      assert.equal(httpRequest.url, '/add-checkpoint');
      const chunks = [];
      for await (const chunk of httpRequest) chunks.push(chunk);
      const wire = Buffer.concat(chunks);
      received.push(wire);
      const result = processAddCheckpoint(wire.toString('utf8'), settings(policy, calls));
      httpResponse.writeHead(result.status);
      httpResponse.end(result.body);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${server.address().port}/add-checkpoint`;
      const result = await fetch(url, { method: 'POST', body: request });
      assert.equal(result.status, expectedStatus);
      assert.deepEqual(Buffer.from(await result.arrayBuffer()), expectedStatus === 200 ? response : Buffer.alloc(0));
      assert.equal(received.length, 1);
      assert.deepEqual(received[0], request);
      assert.equal(calls.sign, expectedStatus === 200 ? 1 : 0);
    } finally { await new Promise(resolve => server.close(resolve)); }
  }
});
