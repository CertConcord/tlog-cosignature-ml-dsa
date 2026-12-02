import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, createSecretKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { getMonitorCheckpoint } from './monitor-client.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/monitor-witness-preflight.json', import.meta.url)));
const source = readFileSync(new URL('../vectors/monitor-key-snapshot.json', import.meta.url));
const mixed = readFileSync(new URL('../vectors/mixed-parameter-set-checkpoint.json', import.meta.url));
const live = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(source), vector.source.sha256);
assert.equal(sha(mixed), vector.mixedSource.sha256);
assert.equal(sha(live), vector.liveSource.sha256);
const note = Buffer.from(vector.noteUtf8Hex, 'hex');
const signingInput = Buffer.from(vector.signingInputHex, 'hex');
assert.equal(note.length, vector.noteBytes);
assert.equal(sha(note), vector.noteSha256);
assert.equal(signingInput.length, vector.signingInputBytes);
assert.equal(sha(signingInput), vector.signingInputSha256);
assert.equal(note.toString('hex'), JSON.parse(source).noteUtf8Hex);
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const privateKey = createPrivateKey({ key: Buffer.from(JSON.parse(live).witness.pkcs8Hex, 'hex'),
  format: 'der', type: 'pkcs8' });
assert.deepEqual(createPublicKey(privateKey).export({ format: 'der', type: 'spki' }),
  Buffer.from(vector.witnessSpkiHex, 'hex'));
const logKey = publicKey(vector.logSpkiHex);

function witnessKey(kind) {
  if (kind === 'public') return publicKey(vector.witnessSpkiHex);
  if (kind === 'private') return privateKey;
  if (kind === 'missing') return undefined;
  if (kind === 'symmetric') return createSecretKey(Buffer.alloc(32, 0x42));
  if (kind === 'der-object') return { key: Buffer.from(vector.witnessSpkiHex, 'hex'), format: 'der', type: 'spki' };
  if (kind === 'ed25519') return publicKey(vector.ed25519SpkiHex);
  if (kind === 'ml-dsa-44') return publicKey(vector.mlDsa44SpkiHex);
  if (kind === 'shaped') return { asymmetricKeyType: 'ml-dsa-87' };
  if (kind === 'prototype-only-public')
    return Object.create(Object.getPrototypeOf(publicKey(vector.witnessSpkiHex)));
  if (kind === 'nonstandard-public') {
    const key = publicKey(vector.witnessSpkiHex);
    Object.setPrototypeOf(key, Object.create(Object.getPrototypeOf(key)));
    return key;
  }
  throw new Error(kind);
}

for (const item of vector.cases) {
  test(`monitor witness preflight: ${item.id}`, async () => {
    let requests = 0;
    let sawRequest;
    const seen = new Promise(resolve => { sawRequest = resolve; });
    let release;
    const held = new Promise(resolve => { release = resolve; });
    const server = createServer(async (request, response) => {
      requests++;
      assert.equal(request.method, 'GET');
      sawRequest();
      if (item.mutation) await held;
      response.writeHead(item.responseStatus ?? 200);
      response.end(item.responseStatus === 404 ? '' : note);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const key = witnessKey(item.key);
      const prefix = `http://127.0.0.1:${server.address().port}/monitor`;
      const origin = item.invalid === 'origin' ? 'bad origin' : vector.origin;
      const witness = { name: item.invalid === 'name' ? 'bad name' : vector.witnessName,
        publicKey: key, at: item.invalid === 'time' ? -1 : vector.at };
      const logKeys = item.invalid === 'log-policy' ? [] : [{ name: vector.origin, publicKey: logKey }];
      const pending = getMonitorCheckpoint(prefix, origin, witness, logKeys);
      if (item.mutation) {
        await Promise.race([seen, new Promise((_, reject) => setTimeout(() => reject(new Error('GET not observed')), 3000))]);
        Object.setPrototypeOf(key, Object.create(Object.getPrototypeOf(key)));
        release();
      }
      if (item.expected === 'VALID') {
        const result = await pending;
        assert.equal(result.status, 200);
        assert.deepEqual(Buffer.from(result.note), note);
        assert.equal(result.timestamp, BigInt(vector.at));
      } else if (item.expected === 'HTTP_404') {
        assert.deepEqual(await pending, { status: 404 });
      } else {
        await assert.rejects(pending, { code: item.expected });
      }
      assert.equal(requests, item.requests);
    } finally {
      release();
      await new Promise(resolve => server.close(resolve));
    }
  });
}
