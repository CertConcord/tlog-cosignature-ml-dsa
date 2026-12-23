import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-state-snapshot.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const request = Buffer.from(vector.requestUtf8Hex, 'hex');
const success = Buffer.from(vector.successUtf8Hex, 'hex');
const conflict = Buffer.from(vector.conflictUtf8Hex, 'hex');
assert.equal(request.length, vector.requestBytes);
assert.equal(sha(request), vector.requestSha256);
assert.equal(success.length, vector.successBytes);
assert.equal(sha(success), vector.successSha256);
assert.equal(conflict.length, vector.conflictBytes);
assert.equal(sha(conflict), vector.conflictSha256);
const witness = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const log = createPublicKey({ key: Buffer.from(vector.log.spkiHex, 'hex'), format: 'der', type: 'spki' });
const signature = Buffer.from(success.toString('utf8').trimEnd().split(' ').at(-1), 'base64').subarray(12);

for (const item of vector.cases) {
  test(`add-checkpoint state snapshot: ${item.id}`, () => {
    const reads = [];
    let signerCalls = 0;
    const size = item.id === 'add-state-conflict-size-8-then-7' ? 8n : 7n;
    const state = item.id === 'add-state-ordinary-size-7' ?
      { size, root: Buffer.from(vector.roots.old7Hex, 'hex'), timestamp: 1n } :
      { get size() {
          const value = reads.length === 0 ?
            (item.id === 'add-state-invalid-size-string' ? '7' : size) : BigInt(item.subsequentGetterValue);
          reads.push(typeof value === 'string' ? '7-string' : String(value));
          return value;
        },
        root: Buffer.from(size === 8n ? vector.roots.alternate8Hex : vector.roots.old7Hex, 'hex'), timestamp: 1n };
    const settings = {
      name: vector.witness.name, publicKey: witness, at: vector.witness.at,
      logKeys: origin => origin === vector.log.origin ? [{ name: origin, publicKey: log }] : null,
      latest: () => state,
      sign() { signerCalls++; return Buffer.from(signature); },
    };
    if (item.expected === 'ADD_CHECKPOINT_POLICY') {
      assert.throws(() => processAddCheckpoint(request.toString('utf8'), settings), { code: item.expected });
      assert.equal(signerCalls, 0);
    } else {
      const result = processAddCheckpoint(request.toString('utf8'), settings);
      const expected = item.response === 'success' ? success : conflict;
      assert.equal(result.status, Number(item.expected.slice(5)));
      assert.deepEqual(Buffer.from(result.body), expected);
      if (result.status === 200) assert.equal(result.record.previousSize, BigInt(item.previousSize));
      else assert.equal(result.contentType, 'text/x.tlog.size');
    }
    assert.deepEqual(reads, item.stateSizeReads);
    assert.equal(signerCalls, item.signerCalls);
  });
}

test('real POST returns fixed success and conflict bytes after one state-size read', async () => {
  let initial = 7n;
  let reads = 0;
  let signerCalls = 0;
  const server = createServer(async (incoming, outgoing) => {
    const chunks = [];
    for await (const chunk of incoming) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    assert.equal(incoming.method, 'POST');
    assert.deepEqual(body, request);
    const result = processAddCheckpoint(body.toString('utf8'), {
      name: vector.witness.name, publicKey: witness, at: vector.witness.at,
      logKeys: origin => origin === vector.log.origin ? [{ name: origin, publicKey: log }] : null,
      latest: () => ({ get size() { reads++; return reads === 1 ? initial : (initial === 7n ? 99n : 7n); },
        root: Buffer.from(initial === 7n ? vector.roots.old7Hex : vector.roots.alternate8Hex, 'hex'), timestamp: 1n }),
      sign() { signerCalls++; return Buffer.from(signature); },
    });
    outgoing.writeHead(result.status, result.contentType ? { 'content-type': result.contentType } : {});
    outgoing.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const url = `http://127.0.0.1:${server.address().port}/add-checkpoint`;
    let response = await fetch(url, { method: 'POST', body: request });
    assert.equal(response.status, 200);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), success);
    assert.deepEqual([reads, signerCalls], [1, 1]);
    initial = 8n; reads = 0; signerCalls = 0;
    response = await fetch(url, { method: 'POST', body: request });
    assert.equal(response.status, 409);
    assert.equal(response.headers.get('content-type'), 'text/x.tlog.size');
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), conflict);
    assert.deepEqual([reads, signerCalls], [1, 0]);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
