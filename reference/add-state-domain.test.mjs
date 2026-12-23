import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-state-domain.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = entry => {
  const value = Buffer.from(entry.utf8Hex, 'hex');
  assert.equal(value.length, entry.bytes);
  assert.equal(sha(value), entry.sha256);
  return value;
};
const request = raw(vector.request);
const success = raw(vector.success);
const witness = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const log = createPublicKey({ key: Buffer.from(vector.log.spkiHex, 'hex'), format: 'der', type: 'spki' });
const signature = Buffer.from(success.toString('utf8').trimEnd().split(' ').at(-1), 'base64').subarray(12);

function settings(size, calls) {
  return {
    name: vector.witness.name, publicKey: witness, at: vector.witness.at,
    logKeys: origin => origin === vector.log.origin ? [{ name: origin, publicKey: log }] : null,
    latest: () => size === 0n ? { size, timestamp: 0n }
      : { size, root: Buffer.from(vector.roots.old7Hex, 'hex'), timestamp: 1n },
    sign() { calls.sign++; return Buffer.from(signature); },
  };
}

for (const item of vector.cases) {
  test(`add-checkpoint state size: ${item.id}`, () => {
    const calls = { sign: 0 };
    const size = BigInt(item.stateSize);
    if (item.expected === 'ADD_CHECKPOINT_POLICY') {
      assert.throws(() => processAddCheckpoint(request.toString('utf8'), settings(size, calls)),
        { code: item.expected });
      assert.deepEqual(raw(item.historicalResponse), Buffer.from(`${size}\n`));
    } else {
      const result = processAddCheckpoint(request.toString('utf8'), settings(size, calls));
      assert.equal(result.status, Number(item.expected.slice(5)));
      assert.deepEqual(Buffer.from(result.body), raw(item.expectedResponse));
      if (result.status === 409) assert.equal(result.contentType, 'text/x.tlog.size');
      else assert.equal(result.record.previousSize, BigInt(item.previousSize));
    }
    assert.equal(calls.sign, item.signerCalls);
  });
}

test('real POST keeps valid conflict bodies and the signed success response', async () => {
  const positive = vector.cases.filter(item => item.expected.startsWith('HTTP_'));
  let current;
  let signerCalls = 0;
  const observed = [];
  const server = createServer(async (incoming, outgoing) => {
    const chunks = [];
    for await (const chunk of incoming) chunks.push(chunk);
    assert.equal(incoming.method, 'POST');
    assert.deepEqual(Buffer.concat(chunks), request);
    const calls = { sign: 0 };
    const result = processAddCheckpoint(request.toString('utf8'), settings(BigInt(current.stateSize), calls));
    signerCalls += calls.sign;
    observed.push({ status: result.status, body: Buffer.from(result.body) });
    outgoing.writeHead(result.status, result.contentType ? { 'content-type': result.contentType } : {});
    outgoing.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}/`;
    for (const item of positive) {
      current = item;
      const result = await postAddCheckpoint(prefix, request.toString('utf8'), {
        name: vector.witness.name, publicKey: witness, at: vector.witness.at,
      });
      assert.equal(result.status, Number(item.expected.slice(5)));
      if (result.status === 409) assert.equal(result.latestSize, BigInt(item.stateSize));
      else assert.deepEqual(result.signature, signature);
      const last = observed.at(-1);
      assert.equal(last.status, result.status);
      assert.deepEqual(last.body, raw(item.expectedResponse));
    }
    assert.equal(observed.length, positive.length);
    assert.equal(signerCalls, 1);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
