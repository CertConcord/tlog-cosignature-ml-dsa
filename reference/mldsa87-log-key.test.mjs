import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { logSignatureStatus, processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { mlDsa87C2spKeyID } from './c2sp-key-id.mjs';
import { snapshotLogKeys } from './log-keys.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/mldsa87-log-key.json', import.meta.url)));
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const keys = {
  mldsa87: publicKey(vector.keys.mldsa87.spkiHex),
  ed25519: publicKey(vector.keys.ed25519.spkiHex),
  mldsa44: publicKey(vector.keys.mldsa44.spkiHex),
  witness: publicKey(vector.keys.witness.spkiHex),
};
const entry = label => label === 'witnessAsLog'
  ? { name: vector.witnessName, publicKey: keys.witness }
  : { name: vector.origin, publicKey: keys[label] };
const text = hex => Buffer.from(hex, 'hex').toString('utf8');
const responseSignature = item => Buffer.from(text(item.responseUtf8Hex).trim().split(' ').pop(), 'base64').subarray(12);

test('the ML-DSA-87 log key ID is the C2SP 0xff key ID, not the experimental hint', () => {
  assert.equal(vector.signatureTypeHex.slice(0, 2), 'ff');
  assert.equal(mlDsa87C2spKeyID(vector.origin, keys.mldsa87).toString('hex'), vector.keys.mldsa87.keyIDHex);
  const [snapshot] = snapshotLogKeys([entry('mldsa87')], 'X');
  assert.equal(snapshot.algorithm, 'ml-dsa-87');
  assert.equal(snapshot.keyID.toString('hex'), vector.keys.mldsa87.keyIDHex);
  for (const wrong of Object.values(vector.keys.mldsa87.wrongKeyIDs)) assert.notEqual(wrong, vector.keys.mldsa87.keyIDHex);
});

test('a native private ML-DSA-87 log key is admitted as its public key', () => {
  const { privateKey, publicKey: derived } = generateKeyPairSync('ml-dsa-87');
  const [snapshot] = snapshotLogKeys([{ name: vector.origin, publicKey: privateKey }], 'X');
  assert.equal(snapshot.publicKey.type, 'public');
  assert.deepEqual(snapshot.keyID, mlDsa87C2spKeyID(vector.origin, derived));
});

test('symmetric and non-native log keys are rejected at admission; ML-DSA-44 is admitted under 0x06', () => {
  const [admitted44] = snapshotLogKeys([{ name: vector.origin, publicKey: keys.mldsa44 }], 'LOG_POLICY');
  assert.equal(admitted44.algorithm, 'ml-dsa-44');
  assert.equal(admitted44.keyID.length, 4);
  assert.throws(() => snapshotLogKeys([{ name: vector.origin, publicKey: new Proxy(keys.mldsa44, {}) }], 'LOG_POLICY'), { code: 'LOG_POLICY' });
  for (const publicKey of [{ asymmetricKeyType: 'ml-dsa-87' }, { asymmetricKeyType: 'ml-dsa-44' }, new Proxy(keys.mldsa87, {})])
    assert.throws(() => snapshotLogKeys([{ name: vector.origin, publicKey }], 'LOG_POLICY'), { code: 'LOG_POLICY' });
  assert.throws(() => snapshotLogKeys([{ name: 'bad name', publicKey: keys.mldsa87 }], 'LOG_POLICY'), { code: 'LOG_POLICY' });
});

test('an ML-DSA-87 log key needs the verification time', () => {
  const checkpoint = parseCheckpointEnvelope(text(vector.cases[0].requestUtf8Hex).slice('old 0\n\n'.length));
  const admitted = snapshotLogKeys([entry('mldsa87')], 'X');
  assert.throws(() => logSignatureStatus(checkpoint, admitted), { code: 'ADD_CHECKPOINT_POLICY' });
  assert.equal(logSignatureStatus(checkpoint, admitted, { at: vector.at }).status, 'verified');
  assert.equal(logSignatureStatus(checkpoint, admitted, { at: vector.logTimestamp - 31, maxFutureSkew: 30 }).status, 'invalid');
});

assert.equal(vector.cases.length, 19);
for (const item of vector.cases) {
  for (const [label, run] of [['text', (wire, settings) => processAddCheckpoint(wire, settings)],
    ['bytes', (wire, settings) => processAddCheckpointBytes(Buffer.from(wire, 'utf8'), settings)]]) {
    test(`ML-DSA-87 log key ${label}: ${item.id}`, () => {
      const wire = text(item.requestUtf8Hex);
      assert.equal(Buffer.byteLength(wire), item.requestBytes);
      let calls = 0;
      const settings = { name: vector.witnessName, publicKey: keys.witness, at: vector.at,
        logKeys: origin => origin === vector.origin ? item.logKeys.map(entry) : null,
        latest: () => ({ size: 0n, timestamp: 0n }),
        sign: () => { calls++; return responseSignature(item); } };
      if (item.expected.startsWith('HTTP_')) {
        const result = run(wire, settings);
        assert.equal(`HTTP_${result.status}`, item.expected);
        if (result.status === 200) {
          assert.equal(Buffer.from(result.body, 'utf8').toString('hex'), item.responseUtf8Hex);
          assert.equal(Buffer.from(result.record.monitorNote, 'utf8').toString('hex'), item.monitorNoteUtf8Hex);
        }
      } else assert.throws(() => run(wire, settings), { code: item.expected });
      assert.equal(calls, item.expected === 'HTTP_200' ? 1 : 0);
    });
  }
}

test('an ML-DSA-87 log signature beside extension lines is not retained', () => {
  const item = vector.cases.find(value => value.id === 'log-mldsa87-with-extension-and-ed25519');
  const monitor = parseCheckpointEnvelope(text(item.monitorNoteUtf8Hex).replace(/— witness[^\n]*\n$/u, ''));
  assert.deepEqual(monitor.signatures.map(s => s.keyID.toString('hex')), [vector.keys.ed25519.keyIDHex]);
});

test('the structural gate accepts the C2SP key ID and not the experimental hint', () => {
  const checkpoint = text(vector.cases[0].requestUtf8Hex).slice('old 0\n\n'.length);
  assertCheckpointLogSignature(checkpoint, { name: vector.origin, keyID: Buffer.from(vector.keys.mldsa87.keyIDHex, 'hex') });
  assert.throws(() => assertCheckpointLogSignature(checkpoint, { name: vector.origin,
    keyID: Buffer.from(vector.keys.mldsa87.wrongKeyIDs.legacyHint, 'hex') }), { code: 'CHECKPOINT_LOG_SIGNATURE_REQUIRED' });
});

async function monitor(note, logKeys) {
  let requests = 0;
  const server = createServer((request, response) => { requests++; response.writeHead(200); response.end(note); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const prefix = `http://127.0.0.1:${server.address().port}/`;
    const witness = { name: vector.witnessName, publicKey: keys.witness, at: vector.at };
    try { return { result: await getMonitorCheckpoint(prefix, vector.origin, witness, logKeys), requests }; }
    catch (error) { return { code: error.code, requests }; }
  } finally { await new Promise(resolve => server.close(resolve)); }
}

test('monitor retrieval verifies an ML-DSA-87 log signature', async () => {
  const only = vector.cases.find(value => value.id === 'log-mldsa87-only');
  const both = vector.cases.find(value => value.id === 'log-ed25519-then-mldsa87');
  const extended = vector.cases.find(value => value.id === 'log-mldsa87-with-extension-and-ed25519');
  const ok = await monitor(Buffer.from(only.monitorNoteUtf8Hex, 'hex'), [entry('mldsa87')]);
  assert.equal(ok.result.status, 200);
  assert.equal(ok.result.size, 1n);
  assert.equal((await monitor(Buffer.from(both.monitorNoteUtf8Hex, 'hex'), [entry('mldsa87')])).result.status, 200);
  assert.equal((await monitor(Buffer.from(both.monitorNoteUtf8Hex, 'hex'), [entry('ed25519')])).result.status, 200);
  assert.equal((await monitor(Buffer.from(only.monitorNoteUtf8Hex, 'hex'), [entry('ed25519')])).code, 'MONITOR_LOG_SIGNATURE');
  assert.equal((await monitor(Buffer.from(extended.monitorNoteUtf8Hex, 'hex'), [entry('mldsa87')])).code, 'MONITOR_LOG_SIGNATURE');
  const conflict = await monitor(Buffer.from(only.monitorNoteUtf8Hex, 'hex'), [entry('mldsa87'), entry('witnessAsLog')]);
  assert.deepEqual(conflict, { code: 'MONITOR_POLICY', requests: 0 });
});
