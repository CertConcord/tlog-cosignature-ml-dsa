import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { processAddCheckpoint } from './add-checkpoint.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const source = JSON.parse(readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url)));
const witnessPrivate = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey({ key: Buffer.from(vector.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const logPublic = createPublicKey({ key: Buffer.from(vector.log.ed25519SpkiHex, 'hex'), format: 'der', type: 'spki' });
const origin = vector.log.origin;
const root = n => Buffer.from(vector.roots[n], 'hex');
const wires = Object.fromEntries(vector.cases.map(item => {
  const bytes = Buffer.from(item.wireUtf8Hex, 'hex');
  assert.equal(createHash('sha256').update(bytes).digest('hex'), item.wireSha256);
  return [item.id, bytes.toString('utf8')];
}));
const admitted = { name: vector.witness.name, publicKey: witnessPublic, at: vector.witness.at };

async function withWitness(handler, run) {
  const posts = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    posts.push({ path: req.url, body: Buffer.concat(chunks).toString('utf8') });
    const result = handler(Buffer.concat(chunks).toString('utf8'));
    res.writeHead(result.status, result.contentType ? { 'content-type': result.contentType } : {});
    res.end(result.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { return await run(`http://127.0.0.1:${server.address().port}/witness`, posts); }
  finally { await new Promise(resolve => server.close(resolve)); }
}
const witnessAt = stateSize => text => processAddCheckpoint(text, {
  ...admitted,
  logKeys: value => (value === origin ? [{ name: origin, publicKey: logPublic }] : null),
  latest: () => (stateSize === 0 ? { size: 0n, timestamp: 0n }
    : { size: BigInt(stateSize), root: root(stateSize), timestamp: 1n }),
  sign: message => sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }),
});

test('client verifies a live add-checkpoint cosignature from the loopback witness', async () => {
  await withWitness(witnessAt(7), async (prefix, posts) => {
    const result = await postAddCheckpoint(prefix, wires['add-extend-7-to-13'], admitted);
    assert.equal(result.status, 200);
    assert.equal(result.timestamp, BigInt(vector.witness.at));
    assert.equal(result.signature.length, 4627);
    assert.deepEqual(posts.map(item => [item.path, item.body]), [['/witness/add-checkpoint', wires['add-extend-7-to-13']]]);
  });
});

test('client returns the recorded size from a 409 response', async () => {
  await withWitness(witnessAt(7), async prefix => {
    assert.deepEqual(await postAddCheckpoint(prefix, wires['add-stale-old-size'], admitted), { status: 409, latestSize: 7n });
  });
});

test('client reports other statuses and rejects malformed requests before sending', async () => {
  await withWitness(witnessAt(13), async (prefix, posts) => {
    await assert.rejects(postAddCheckpoint(prefix, wires['add-bad-proof-byte'], admitted),
      error => error.code === 'ADD_CHECKPOINT_HTTP_STATUS' && error.status === 422);
    await assert.rejects(postAddCheckpoint(prefix, wires['add-old-size-leading-zero'], admitted), { code: 'ADD_CHECKPOINT_OLD_SIZE' });
    await assert.rejects(postAddCheckpoint(prefix, wires['add-64-proof-lines'], admitted), { code: 'ADD_CHECKPOINT_REQUEST' });
    assert.equal(posts.length, 1);
  });
});

test('client rejects a response from another key, a forged signature and a malformed conflict body', async () => {
  const other = generateKeyPairSync('ml-dsa-87');
  const frozen = Buffer.from(vector.cases.find(item => item.id === 'add-extend-7-to-13').responseUtf8Hex, 'hex').toString('utf8');
  await withWitness(() => ({ status: 200, body: frozen }), async prefix => {
    await assert.rejects(postAddCheckpoint(prefix, wires['add-extend-7-to-13'], { ...admitted, publicKey: other.publicKey }),
      { code: 'ADD_CHECKPOINT_RESPONSE' });
    await assert.rejects(postAddCheckpoint(prefix, wires['add-extend-13-to-20'], admitted), { code: 'ADD_CHECKPOINT_SIGNATURE' });
    assert.equal((await postAddCheckpoint(prefix, wires['add-extend-7-to-13'], admitted)).status, 200);
  });
  await withWitness(() => ({ status: 409, body: '07\n', contentType: 'text/x.tlog.size' }), async prefix => {
    await assert.rejects(postAddCheckpoint(prefix, wires['add-stale-old-size'], admitted), { code: 'ADD_CHECKPOINT_CONFLICT_BODY' });
  });
  await withWitness(() => ({ status: 409, body: '7\n' }), async prefix => {
    await assert.rejects(postAddCheckpoint(prefix, wires['add-stale-old-size'], admitted), { code: 'ADD_CHECKPOINT_CONFLICT_BODY' });
  });
});

test('client ignores a malformed line from an unknown key', async () => {
  for (const item of vector.clientCases) {
    const body = Buffer.from(item.responseUtf8Hex, 'hex').toString('utf8');
    await withWitness(() => ({ status: 200, body }), async prefix => {
      const result = await postAddCheckpoint(prefix, wires[item.requestCase], admitted);
      assert.equal(item.expected, 'VALID');
      assert.equal(result.status, 200);
      assert.equal(body.endsWith(result.line), true);
    });
  }
});

test('client rejects a future-dated cosignature beyond the allowed skew', async () => {
  await withWitness(witnessAt(7), async prefix => {
    await assert.rejects(postAddCheckpoint(prefix, wires['add-extend-7-to-13'], { ...admitted, at: vector.witness.at - 31 }),
      { code: 'ADD_CHECKPOINT_RESPONSE_TIME' });
  });
});
