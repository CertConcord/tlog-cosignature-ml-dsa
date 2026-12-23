import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { postSignSubtree } from './client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeResponse } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/mldsa-key-id-collision.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const keys = Object.fromEntries(Object.entries(vector.keys).map(([label, item]) =>
  [label, createPublicKey({ key: Buffer.from(item.spkiHex, 'hex'), format: 'der', type: 'spki' })]));
const wires = Object.fromEntries(Object.entries(vector.wires).map(([id, item]) => {
  const bytes = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return [id, bytes.toString('utf8')];
}));
const { collidingName, witnessedOrigin, serviceName, at } = vector;
const keyID = (name, key) => (key.asymmetricKeyType === 'ml-dsa-44' ? mlDsa44C2spKeyID : mlDsa87C2spKeyID)(name, key).toString('hex');

test('each pair holds two distinct keys with one key ID', () => {
  for (const pair of ['44-44', '87-87', '44-87']) {
    const [a, b] = [keys[`${pair}/a`], keys[`${pair}/b`]];
    assert.equal(`${a.asymmetricKeyType.slice(-2)}-${b.asymmetricKeyType.slice(-2)}`, pair);
    assert.equal(a.equals(b), false);
    assert.equal(keyID(collidingName, a), vector.keys[`${pair}/a`].keyIDHex);
    assert.equal(keyID(collidingName, b), vector.keys[`${pair}/a`].keyIDHex);
  }
});

async function serve(body, call) {
  let requests = 0;
  const server = createServer((request, response) => { requests++; request.resume(); response.writeHead(200); response.end(body); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { await call(`http://127.0.0.1:${server.address().port}/witness`); return { actual: 'VALID', requests }; }
  catch (error) { return { actual: error.code, requests }; }
  finally { await new Promise(resolve => server.close(resolve)); }
}

assert.equal(vector.cases.length, 104);
const byID = new Map(vector.cases.map(item => [item.id, item]));
for (const item of vector.cases) {
  test(`ML-DSA key ID collision: ${item.id}`, async () => {
    const text = wires[item.wire], body = wires[item.response];
    const witness = { name: collidingName, publicKey: keys[item.registered[0]], at };
    let signerCalls = 0, requests = 0, actual = 'VALID';
    if (item.entry.startsWith('processAddCheckpoint')) {
      const stored = vector.services[item.wire];
      const settings = { name: serviceName, publicKey: keys.service, at, latest: () => ({ size: 0n, timestamp: 0n }),
        logKeys: origin => origin === collidingName ? item.registered.map(label => ({ name: collidingName, publicKey: keys[label] })) : null,
        sign: () => { signerCalls++; const line = Buffer.from(stored.responseUtf8Hex, 'hex').toString('utf8');
          return Buffer.from(line.slice(line.lastIndexOf(' ') + 1, -1), 'base64').subarray(12); } };
      const result = item.entry === 'processAddCheckpoint' ? processAddCheckpoint(text, settings)
        : processAddCheckpointBytes(Buffer.from(text, 'utf8'), settings);
      actual = `HTTP_${result.status}`;
      if (result.status === 200) {
        assert.equal(Buffer.from(result.body, 'utf8').toString('hex'), stored.responseUtf8Hex);
        assert.equal(sha(Buffer.from(result.record.monitorNote, 'utf8')), stored.monitorNoteSha256);
      } else assert.equal(result.body, '');
    } else if (item.entry.startsWith('verifySubtree')) {
      try {
        if (item.entry === 'verifySubtreeCheckpoint') verifySubtreeCheckpoint(text.slice(text.indexOf('\n\n') + 2), witness);
        else if (item.entry === 'verifySubtreeRequest') verifySubtreeRequest(text, witness);
        else verifySubtreeResponse(text, body, witness);
      } catch (error) { actual = error.code; }
    } else if (item.entry === 'postSignSubtree') ({ actual, requests } = await serve(body, prefix => postSignSubtree(prefix, text, witness)));
    else if (item.entry === 'postAddCheckpoint') ({ actual, requests } = await serve(body, prefix => postAddCheckpoint(prefix, text, witness)));
    else {
      assert.equal(item.entry, 'getMonitorCheckpoint');
      ({ actual, requests } = await serve(text, prefix => getMonitorCheckpoint(prefix, witnessedOrigin, witness,
        [{ name: witnessedOrigin, publicKey: keys.witnessedLog }])));
    }
    assert.equal(actual, item.expected);
    assert.equal(signerCalls, item.signerCalls);
    assert.equal(requests, item.requests);
    // Every rejection names the accepted case in which the registered key signed.
    const accepted = ['VALID', 'HTTP_200'];
    if (accepted.includes(item.expected)) assert.equal(item.control, undefined);
    else assert(accepted.includes(byID.get(item.control).expected) && byID.get(item.control).entry === item.entry);
  });
}
