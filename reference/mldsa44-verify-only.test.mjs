import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { processAddCheckpoint, processAddCheckpointBytes, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { mlDsa44C2spKeyID, mlDsa44RawPublicKey, mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { postSignSubtree } from './client.mjs';
import { admitMlDsa44PublicKey, isMlDsa44Key, mlDsa87KeyID, verifyMlDsa44Cosignature } from './extension.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { snapshotLogKeys } from './log-keys.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeResponse } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/mldsa44-verify-only.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const keys = Object.fromEntries(Object.entries(vector.keys).map(([label, item]) => [label, publicKey(item.spkiHex)]));
const wires = Object.fromEntries(Object.entries(vector.wires).map(([id, item]) => {
  const bytes = Buffer.from(item.utf8Hex, 'hex');
  assert.equal(bytes.length, item.bytes);
  assert.equal(sha(bytes), item.sha256);
  return [id, bytes.toString('utf8')];
}));

test('key IDs are bound to the parameter set', () => {
  const { origin, witnessName } = vector;
  assert.equal(mlDsa44C2spKeyID(origin, keys.log44).toString('hex'), vector.keys.log44.keyIDHex);
  assert.equal(mlDsa44C2spKeyID(witnessName, keys.witness44).toString('hex'), vector.keys.witness44.keyIDHex);
  assert.equal(mlDsa87C2spKeyID(origin, keys.log87).toString('hex'), vector.keys.log87.keyIDHex);
  assert.equal(mlDsa87KeyID(witnessName, keys.witness87).toString('hex'), vector.keys.witness87.keyHintHex);
  assert.equal(mlDsa44RawPublicKey(keys.log44).length, 1312);
  assert.throws(() => mlDsa44C2spKeyID(origin, keys.log87), { code: 'NOTE_KEY_SCHEME' });
  assert.throws(() => mlDsa87C2spKeyID(origin, keys.log44), { code: 'NOTE_KEY_SCHEME' });
  assert.equal(isMlDsa44Key(keys.log44), true);
  assert.equal(isMlDsa44Key(keys.log87), false);
  assert.equal(isMlDsa44Key(new Proxy(keys.log44, {})), false);
  assert.equal(isMlDsa44Key({ asymmetricKeyType: 'ml-dsa-44' }), false);
  assert.throws(() => admitMlDsa44PublicKey(keys.witness87), { code: 'NOTE_KEY_SCHEME' });
  const [admitted] = snapshotLogKeys([{ name: origin, publicKey: keys.log44 }], 'LOG_POLICY');
  assert.equal(admitted.algorithm, 'ml-dsa-44');
  assert.equal(admitted.keyID.toString('hex'), vector.keys.log44.keyIDHex);
});

test('an ML-DSA-44 cosignature verifies only at 2,420 bytes', () => {
  const context = { name: vector.origin, origin: vector.origin, start: 0n, end: 1n,
    root: Buffer.from(vector.rootHex, 'hex'), timestamp: BigInt(vector.logTimestamp) };
  const text = wires['add-log44'];
  const payload = Buffer.from(text.slice(text.lastIndexOf(' ') + 1, -1), 'base64');
  const signature = payload.subarray(12);
  assert.equal(verifyMlDsa44Cosignature(context, signature, keys.log44), true);
  assert.equal(verifyMlDsa44Cosignature(context, signature.subarray(0, 2419), keys.log44), false);
  assert.equal(verifyMlDsa44Cosignature(context, Buffer.concat([signature, Buffer.alloc(1)]), keys.log44), false);
  assert.throws(() => verifyMlDsa44Cosignature(context, signature, keys.log87), { code: 'NOTE_KEY_SCHEME' });
});

async function serve(status, body, call) {
  let requests = 0;
  const server = createServer((request, response) => { requests++; request.resume(); response.writeHead(status); response.end(body); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { await call(`http://127.0.0.1:${server.address().port}/witness`); return { actual: 'VALID', requests }; }
  catch (error) { return { actual: error.code, requests }; }
  finally { await new Promise(resolve => server.close(resolve)); }
}
const code = fn => { try { fn(); return 'VALID'; } catch (error) { return error.code; } };
const emitted = item => {
  if (!item.responseUtf8Hex) return Buffer.alloc(4627);
  const text = Buffer.from(item.responseUtf8Hex, 'hex').toString('utf8');
  return Buffer.from(text.slice(text.lastIndexOf(' ') + 1, -1), 'base64').subarray(12);
};

assert.equal(vector.cases.length, 63);
for (const item of vector.cases) {
  test(`ML-DSA-44 verify-only: ${item.id}`, async () => {
    const text = wires[item.wire];
    const witness = { name: vector.witnessName, publicKey: keys[item.witnessKey], at: vector.at };
    let signerCalls = 0, requests = 0, actual;
    const sign = () => { signerCalls++; return emitted(item); };
    if (item.entry.startsWith('processAddCheckpoint')) {
      const settings = { name: vector.witnessName, publicKey: keys[item.witnessKey], at: vector.at,
        logKeys: value => value === vector.origin ? item.logKeys.map(label => ({ name: vector.origin, publicKey: keys[label] })) : null,
        latest: () => ({ size: 0n, timestamp: 0n }), sign };
      try {
        const result = item.entry === 'processAddCheckpoint' ? processAddCheckpoint(text, settings)
          : processAddCheckpointBytes(Buffer.from(text, 'utf8'), settings);
        actual = `HTTP_${result.status}`;
        if (result.status === 200) {
          assert.equal(Buffer.from(result.body, 'utf8').toString('hex'), item.responseUtf8Hex);
          assert.equal(Buffer.from(result.record.monitorNote, 'utf8').toString('hex'), item.monitorNoteUtf8Hex);
        } else assert.equal(result.body, '');
      } catch (error) { actual = error.code; }
    } else if (item.entry.startsWith('processSignSubtree')) {
      const settings = { ...witness, originKnown: value => value === vector.origin, sign };
      try {
        const result = item.entry === 'processSignSubtree' ? processSignSubtree(text, settings)
          : processSignSubtreeBytes(Buffer.from(text, 'utf8'), settings);
        actual = `HTTP_${result.status}`;
      } catch (error) { actual = error.code; }
    } else if (item.entry === 'verifySubtreeCheckpoint') actual = code(() => verifySubtreeCheckpoint(text.slice(text.indexOf('\n\n') + 2), witness));
    else if (item.entry === 'verifySubtreeRequest') actual = code(() => verifySubtreeRequest(text, witness));
    else if (item.entry === 'verifySubtreeResponse') actual = code(() => verifySubtreeResponse(text, wires[item.response], witness));
    else if (item.entry === 'postSignSubtree') ({ actual, requests } = await serve(200, wires[item.response], prefix => postSignSubtree(prefix, text, witness)));
    else if (item.entry === 'postAddCheckpoint') ({ actual, requests } = await serve(200, wires[item.response], prefix => postAddCheckpoint(prefix, text, witness)));
    else {
      assert.equal(item.entry, 'getMonitorCheckpoint');
      const logKeys = item.logKeys.map(label => ({ name: label.startsWith('witness') ? vector.witnessName : vector.origin, publicKey: keys[label] }));
      const served = processMonitorCheckpoint(sha(Buffer.from(vector.origin)) + '/checkpoint', () => text);
      ({ actual, requests } = await serve(served.status, served.body, prefix => getMonitorCheckpoint(prefix, vector.origin, witness, logKeys)));
    }
    assert.equal(actual, item.expected);
    assert.equal(signerCalls, item.signerCalls);
    assert.equal(requests, item.requests);
  });
}
