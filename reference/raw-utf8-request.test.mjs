import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { mlDsa87KeyID } from './extension.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { verifySubtreeRequest, verifySubtreeResponse } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/raw-utf8-request.json', import.meta.url)));
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(sourceBytes), vector.sources.sourceLiveVectorSha256);
const source = JSON.parse(sourceBytes);
const privateKey = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey({ key: Buffer.from(vector.publicSpkiHex, 'hex'), format: 'der', type: 'spki' });
assert.equal(createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).toString('hex'), vector.publicSpkiHex);
const admitted = { name: vector.name, publicKey, at: vector.at };
const bytes = Object.fromEntries(vector.cases.map(item => {
  const value = Buffer.from(item.bytesHex, 'hex');
  assert.equal(value.length, item.bytes);
  assert.equal(sha(value), item.sha256);
  return [item.id, value];
}));
const valid = bytes['raw-utf8-valid'];
const responseBytes = Buffer.from(vector.response.wireAsciiHex, 'hex');
assert.equal(responseBytes.length, vector.response.wireBytes);
assert.equal(sha(responseBytes), vector.response.wireSha256);
const signed = message => sign(null, message, { key: privateKey, context: Buffer.alloc(0) });

function settings(calls) {
  return {
    ...admitted,
    originKnown(origin) { calls.origin++; assert.equal(origin, vector.origin); return true; },
    sign(message) {
      calls.sign++;
      assert.equal(Buffer.from(message).toString('hex'), vector.response.signingInputHex);
      return signed(message);
    },
  };
}

test('raw UTF-8 vector binds the admitted U+FFFD witness name', () => {
  assert.equal(Buffer.from(vector.name).toString('hex'), vector.nameUtf8Hex);
  assert.equal(mlDsa87KeyID(vector.name, publicKey).toString('hex'), vector.keyHintHex);
  assert.equal(valid.subarray(vector.replacedOffset, vector.replacedOffset + 3).toString('hex'), 'efbfbd');
  assert.equal(verifySubtreeRequest(valid.toString('utf8'), admitted).origin, vector.origin);
  verifySubtreeResponse(valid.toString('utf8'), responseBytes.toString('ascii'), admitted);
});

for (const item of vector.cases) {
  test(`raw request bytes: ${item.id}`, () => {
    const calls = { origin: 0, sign: 0 };
    const result = processSignSubtreeBytes(bytes[item.id], settings(calls));
    assert.equal(result.status, item.status);
    if (item.status === 200) {
      verifySubtreeResponse(valid.toString('utf8'), result.body, admitted);
      assert.deepEqual(calls, { origin: 1, sign: 1 });
    } else {
      assert.equal(result.body, '');
      assert.deepEqual(calls, { origin: 0, sign: 0 });
    }
  });
}

test('lossy decoding of the invalid byte reproduces the signed text', () => {
  const lossy = bytes['raw-utf8-invalid-byte'].toString('utf8');
  assert.equal(lossy, valid.toString('utf8'));
  assert.equal(processSignSubtree(lossy, settings({ origin: 0, sign: 0 })).status, 200);
  assert.equal(processSignSubtreeBytes(bytes['raw-utf8-invalid-byte'], settings({ origin: 0, sign: 0 })).status, 400);
});

test('raw entry point keeps caller errors separate from client errors', () => {
  const calls = { origin: 0, sign: 0 };
  for (const value of [valid.toString('utf8'), [...valid], valid.buffer, new Proxy(valid, {}), null])
    assert.throws(() => processSignSubtreeBytes(value, settings(calls)), { code: 'SUBTREE_REQUEST_BYTES' });
  assert.throws(() => processSignSubtreeBytes(valid, { ...admitted }), { code: 'SUBTREE_POLICY' });
  assert.equal(processSignSubtreeBytes(new Uint8Array(valid), settings(calls)).status, 200);
  const oversized = Buffer.alloc(1048577, 0x61);
  assert.equal(processSignSubtreeBytes(oversized, settings(calls)).status, 400);
  assert.deepEqual(calls, { origin: 1, sign: 1 });
});

test('real HTTP loopback passes raw body bytes to the strict entry point', async () => {
  const calls = { origin: 0, sign: 0 };
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const result = processSignSubtreeBytes(Buffer.concat(chunks), settings(calls));
    res.writeHead(result.status);
    res.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const post = body => new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port: server.address().port, path: '/sign-subtree', method: 'POST',
      headers: { 'content-length': body.length } }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.end(body);
  });
  try {
    for (const item of vector.cases) {
      const result = await post(bytes[item.id]);
      assert.equal(result.status, item.status, item.id);
      if (item.status === 200) verifySubtreeResponse(valid.toString('utf8'), result.body.toString('ascii'), admitted);
      else assert.equal(result.body.length, 0, item.id);
    }
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
  assert.deepEqual(calls, { origin: 1, sign: 1 });
});
