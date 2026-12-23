import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { getMonitorCheckpoint } from './monitor-client.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/monitor-key-snapshot.json', import.meta.url)));
const source = readFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url));
const note = Buffer.from(vector.noteUtf8Hex, 'hex');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(source), vector.source.sha256);
assert.equal(note.length, vector.noteBytes);
assert.equal(sha(note), vector.noteSha256);
const publicKey = spkiHex => createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
const correct = publicKey(vector.correctLogSpkiHex);
const wrong = publicKey(vector.wrongLogSpkiHex);
const witness = { name: vector.witness.name, publicKey: publicKey(vector.witness.spkiHex), at: vector.witness.at };

function key(kind) {
  if (kind === 'invalid') return { name: vector.origin, publicKey: { asymmetricKeyType: 'ed25519' } };
  return { name: vector.origin, publicKey: kind === 'correct' ? correct : wrong };
}

for (const item of vector.cases) {
  test(`monitor admitted log key snapshot: ${item.id}`, async () => {
    let requests = 0;
    let observed;
    const seen = new Promise(resolve => { observed = resolve; });
    let release;
    const hold = new Promise(resolve => { release = resolve; });
    const server = createServer(async (request, response) => {
      requests++;
      assert.equal(request.method, 'GET');
      observed();
      await hold;
      response.writeHead(item.expected === 'HTTP_404' ? 404 : 200);
      response.end(item.expected === 'HTTP_404' ? '' : note);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      let keys = item.initial.map(key);
      if (item.initial[0] === 'revoked') {
        const value = Proxy.revocable([], {});
        value.revoke();
        keys = value.proxy;
      }
      const prefix = `http://127.0.0.1:${server.address().port}/monitor`;
      const pending = getMonitorCheckpoint(prefix, vector.origin, witness, keys);
      if (item.requests) {
        await seen;
        if (item.mutation === 'entry') Object.assign(keys[0], key(item.after[0]));
        else keys.splice(0, keys.length, ...item.after.map(key));
        release();
      }
      if (item.expected === 'VALID') assert.equal((await pending).status, 200);
      else if (item.expected === 'HTTP_404') assert.deepEqual(await pending, { status: 404 });
      else await assert.rejects(pending, { code: item.expected });
      assert.equal(requests, item.requests);
    } finally {
      release();
      await new Promise(resolve => server.close(resolve));
    }
  });
}

test('monitor reads each ordinary log key field once before GET', async () => {
  let nameReads = 0;
  let keyReads = 0;
  let requests = 0;
  const entry = {
    get name() { nameReads++; return vector.origin; },
    get publicKey() { keyReads++; return correct; },
  };
  const server = createServer((_request, response) => {
    requests++;
    response.end(note);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}/monitor`;
    assert.equal((await getMonitorCheckpoint(prefix, vector.origin, witness, [entry])).status, 200);
    assert.deepEqual([nameReads, keyReads, requests], [1, 1, 1]);
  } finally { await new Promise(resolve => server.close(resolve)); }
});

test('the next monitor GET uses the updated log policy', async () => {
  let requests = 0;
  const server = createServer((_request, response) => {
    requests++;
    response.end(note);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}/monitor`;
    const keys = [key('wrong')];
    await assert.rejects(getMonitorCheckpoint(prefix, vector.origin, witness, keys), { code: 'MONITOR_LOG_SIGNATURE' });
    Object.assign(keys[0], key('correct'));
    assert.equal((await getMonitorCheckpoint(prefix, vector.origin, witness, keys)).status, 200);
    assert.equal(requests, 2);
  } finally { await new Promise(resolve => server.close(resolve)); }
});
