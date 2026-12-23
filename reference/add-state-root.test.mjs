import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-state-root.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = item => {
  const bytes = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return bytes;
};
const request = raw(vector.request);
const success = raw(vector.success);
const witness = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const log = createPublicKey({ key: Buffer.from(vector.log.spkiHex, 'hex'), format: 'der', type: 'spki' });
const signature = Buffer.from(success.toString('utf8').trimEnd().split(' ').at(-1), 'base64').subarray(12);
const oldRoot = Buffer.from(vector.roots.old7Hex, 'hex');

function root(label) {
  if (label === 'old7') return Buffer.from(oldRoot);
  if (label === 'wrong') return Buffer.from(vector.roots.wrongHex, 'hex');
  if (label === 'short') return Buffer.from(vector.roots.shortHex, 'hex');
  if (label === 'spoof') return Object.create(Buffer.prototype);
  if (label === 'proxy') return new Proxy(Buffer.from(oldRoot), {});
  if (label === 'offset') {
    const backing = Buffer.alloc(40);
    oldRoot.copy(backing, 4);
    return backing.subarray(4, 36);
  }
  throw new Error(`Unexpected root label: ${label}`);
}

function settings(item, counters) {
  let next = 0;
  const state = {
    size: BigInt(item.stateSize),
    timestamp: 1n,
    get root() {
      counters.rootReads++;
      const label = item.rootsReturned[Math.min(next++, item.rootsReturned.length - 1)];
      if (label === 'unread') throw new Error('root getter must not be read');
      return root(label);
    },
  };
  return {
    name: vector.witness.name, publicKey: witness, at: vector.witness.at,
    logKeys: origin => origin === vector.log.origin ? [{ name: origin, publicKey: log }] : null,
    latest: () => state,
    sign() { counters.signerCalls++; return Buffer.from(signature); },
  };
}

for (const item of vector.cases) {
  test(`add-checkpoint state root: ${item.id}`, () => {
    const counters = { rootReads: 0, signerCalls: 0 };
    if (item.expected === 'ADD_CHECKPOINT_POLICY') {
      assert.throws(() => processAddCheckpoint(request.toString('utf8'), settings(item, counters)),
        { code: 'ADD_CHECKPOINT_POLICY' });
      assert.equal(item.expectedResponse, null);
    } else {
      const response = processAddCheckpoint(request.toString('utf8'), settings(item, counters));
      assert.equal(response.status, Number(item.expected.slice(5)));
      assert.deepEqual(Buffer.from(response.body), raw(item.expectedResponse));
      if (response.status === 200) assert.equal(response.record.previousSize, 7n);
      if (response.status === 409) assert.equal(response.contentType, 'text/x.tlog.size');
    }
    assert.equal(counters.rootReads, item.rootReads);
    assert.equal(counters.signerCalls, item.signerCalls);
  });
}

test('real POST preserves 200, 409 and 422 bytes with one admitted root', async () => {
  const ids = ['add-state-root-stable', 'add-state-root-conflict', 'add-state-root-zero', 'add-state-root-wrong-then-valid'];
  let current;
  const seen = [];
  const server = createServer(async (incoming, outgoing) => {
    const chunks = [];
    for await (const chunk of incoming) chunks.push(chunk);
    assert.equal(incoming.method, 'POST');
    assert.deepEqual(Buffer.concat(chunks), request);
    const counters = { rootReads: 0, signerCalls: 0 };
    const response = processAddCheckpoint(request.toString('utf8'), settings(current, counters));
    seen.push({ id: current.id, status: response.status, body: Buffer.from(response.body), counters });
    outgoing.writeHead(response.status, response.contentType ? { 'content-type': response.contentType } : {});
    outgoing.end(response.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}/`;
    for (const id of ids) {
      current = vector.cases.find(item => item.id === id);
      if (current.expected === 'HTTP_422') {
        const response = await fetch(new URL('add-checkpoint', prefix), { method: 'POST', body: request });
        assert.equal(response.status, 422);
        assert.deepEqual(Buffer.from(await response.arrayBuffer()), raw(current.expectedResponse));
      } else {
        const response = await postAddCheckpoint(prefix, request.toString('utf8'), {
          name: vector.witness.name, publicKey: witness, at: vector.witness.at,
        });
        assert.equal(response.status, Number(current.expected.slice(5)));
        if (response.status === 409) assert.equal(response.latestSize, BigInt(current.stateSize));
        else assert.deepEqual(response.signature, signature);
      }
      const last = seen.at(-1);
      assert.equal(last.id, id);
      assert.equal(last.status, Number(current.expected.slice(5)));
      assert.deepEqual(last.body, raw(current.expectedResponse));
      assert.equal(last.counters.rootReads, current.rootReads);
      assert.equal(last.counters.signerCalls, current.signerCalls);
    }
    assert.equal(seen.length, ids.length);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
