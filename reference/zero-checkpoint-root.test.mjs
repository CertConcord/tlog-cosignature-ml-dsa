import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { postSignSubtree } from './client.mjs';
import { mlDsa87KeyID, subtreeInput } from './extension.mjs';
import { processSignSubtreeBytes } from './http.mjs';
import { verifySubtreeRequest, verifySubtreeResponse } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/zero-checkpoint-root.json', import.meta.url)));
const source = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const sha = value => createHash('sha256').update(value).digest('hex');
assert.equal(sha(source), vector.sourceWitnessVectorSha256);
const publicKey = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const admitted = { name: vector.witness.name, publicKey, at: Number(vector.witness.at) };
assert.equal(mlDsa87KeyID(admitted.name, publicKey).toString('hex'), vector.witness.keyIDHex);
const canonical = vector.cases[0];
const wrong = vector.cases[1];
const nonzero = vector.cases[2];
const wire = item => Buffer.from(item.requestUtf8Hex, 'hex');
const response = Buffer.from(canonical.expectedResponseUtf8Hex, 'hex');
const signature = Buffer.from(response.toString('ascii').slice(0, -1), 'base64');

test('signed zero-size checkpoint wires and canonical response', () => {
  assert.equal(vector.emptyRootHex, sha(Buffer.alloc(0)));
  for (const item of vector.cases) {
    const bytes = wire(item);
    assert.equal(bytes.length, item.requestBytes);
    assert.equal(sha(bytes), item.requestSha256);
    assert.equal(Buffer.from(item.checkpointUtf8Hex, 'hex').toString('utf8'),
      bytes.toString('utf8').slice(bytes.toString('utf8').indexOf('\n\n') + 2));
    assert.equal(verify(null, Buffer.from(item.checkpointSigningInputHex, 'hex'),
      { key: publicKey, context: Buffer.alloc(0) }, Buffer.from(item.checkpointSignatureHex, 'hex')), true);
  }
  assert.equal(response.length, canonical.expectedResponseBytes);
  assert.equal(sha(response), canonical.expectedResponseSha256);
  assert.equal(verifySubtreeRequest(wire(canonical).toString('utf8'), admitted).origin, vector.origin);
  assert.deepEqual(verifySubtreeResponse(wire(canonical).toString('utf8'), response.toString('ascii'), admitted), signature);
  let signerCalls = 0;
  const result = processSignSubtreeBytes(wire(canonical), {
    ...admitted, originKnown: origin => origin === vector.origin,
    sign(input) {
      signerCalls++;
      assert.deepEqual(Buffer.from(input), subtreeInput({ name: admitted.name, origin: vector.origin,
        start: 0n, end: 0n, root: Buffer.from(vector.emptyRootHex, 'hex'), timestamp: 0n }));
      return signature;
    },
  });
  assert.equal(result.status, canonical.expectedStatus);
  assert.equal(signerCalls, canonical.expectedSignerCalls);
  assert.deepEqual(Buffer.from(result.body), response);
});

test('noncanonical zero-size checkpoint root fails before signing', () => {
  assert.notEqual(wrong.checkpointRootHex, vector.emptyRootHex);
  assert.throws(() => verifySubtreeRequest(wire(wrong).toString('utf8'), admitted), { code: wrong.expectedVerify });
  let signerCalls = 0;
  const result = processSignSubtreeBytes(wire(wrong), {
    ...admitted, originKnown: () => true,
    sign() { signerCalls++; return signature; },
  });
  assert.equal(result.status, wrong.expectedStatus);
  assert.equal(result.body, '');
  assert.equal(signerCalls, wrong.expectedSignerCalls);
});

test('empty range under a nonzero checkpoint keeps the MTC boundary', () => {
  assert.equal(nonzero.treeSize, '1');
  assert.equal(nonzero.checkpointRootHex, sha(Buffer.concat([Buffer.from([0]), Buffer.from(nonzero.leafAscii)])));
  assert.equal(verifySubtreeRequest(wire(nonzero).toString('utf8'), admitted).origin, vector.origin);
  const nonzeroResponse = Buffer.from(nonzero.expectedResponseUtf8Hex, 'hex');
  assert.equal(nonzeroResponse.length, nonzero.expectedResponseBytes);
  assert.equal(sha(nonzeroResponse), nonzero.expectedResponseSha256);
  assert.deepEqual(verifySubtreeResponse(wire(nonzero).toString('utf8'), nonzeroResponse.toString('ascii'), admitted),
    Buffer.from(nonzeroResponse.toString('ascii').slice(0, -1), 'base64'));
});

test('loopback client preflight and raw witness POST keep exact bytes', async () => {
  const seen = [];
  const nonzeroSignature = Buffer.from(nonzero.expectedResponseUtf8Hex, 'hex').toString('ascii').slice(0, -1);
  const nonzeroInput = subtreeInput({ name: admitted.name, origin: vector.origin,
    start: 1n, end: 1n, root: Buffer.from(vector.emptyRootHex, 'hex'), timestamp: 0n });
  let signerCalls = 0;
  const server = createServer(async (request, reply) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const bytes = Buffer.concat(chunks);
    seen.push({ method: request.method, path: request.url, bytes });
    const result = processSignSubtreeBytes(bytes, {
      ...admitted, originKnown: origin => origin === vector.origin,
      sign(input) {
        signerCalls++;
        return Buffer.from(Buffer.from(input).equals(nonzeroInput) ? nonzeroSignature :
          response.toString('ascii').slice(0, -1), 'base64');
      },
    });
    reply.writeHead(result.status);
    reply.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const endpoint = `http://127.0.0.1:${server.address().port}/witness`;
  try {
    assert.deepEqual(await postSignSubtree(endpoint, wire(canonical).toString('utf8'), admitted), signature);
    assert.equal(seen.length, canonical.expectedClientPostCount);
    assert.deepEqual(await postSignSubtree(endpoint, wire(nonzero).toString('utf8'), admitted),
      Buffer.from(nonzeroSignature, 'base64'));
    assert.equal(seen.length, canonical.expectedClientPostCount + nonzero.expectedClientPostCount);
    await assert.rejects(postSignSubtree(endpoint, wire(wrong).toString('utf8'), admitted),
      { code: wrong.expectedVerify });
    assert.equal(seen.length, canonical.expectedClientPostCount + nonzero.expectedClientPostCount + wrong.expectedClientPostCount);
    const raw = await fetch(endpoint + '/sign-subtree', { method: 'POST', body: wire(wrong), redirect: 'manual' });
    assert.equal(raw.status, wrong.expectedStatus);
    assert.equal(await raw.text(), '');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
  assert.equal(seen.length, 3);
  assert.equal(signerCalls, 2);
  assert.equal(seen[0].method, 'POST');
  assert.equal(seen[0].path, '/witness/sign-subtree');
  assert.deepEqual(seen[0].bytes, wire(canonical));
  assert.deepEqual(seen[1].bytes, wire(nonzero));
  assert.deepEqual(seen[2].bytes, wire(wrong));
});
