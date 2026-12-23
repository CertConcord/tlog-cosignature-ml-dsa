import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { mlDsa87KeyID } from './extension.mjs';
import { parseMonitorCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/witness-timestamp-order.json', import.meta.url)));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const raw = entry => {
  const bytes = Buffer.from(entry.utf8Hex, 'hex');
  assert.equal(bytes.length, entry.bytes);
  assert.equal(sha(bytes), entry.sha256);
  return bytes;
};
const publicKey = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const witness = { name: vector.witness.name, publicKey: publicKey(vector.witness.spkiHex) };
const logKeys = vector.log.ed25519SpkiHex.map(hex => ({ name: vector.log.origin, publicKey: publicKey(hex) }));
const requests = Object.fromEntries(Object.entries(vector.requests).map(([name, entry]) => [name, raw(entry)]));
const signatureOf = response => Buffer.from(response.toString('utf8').trimEnd().split(' ').at(-1), 'base64').subarray(12);
const root = size => Buffer.from(vector.rootsHex[size], 'hex');
const timeOf = spec => spec.type === 'missing' ? undefined : spec.type === 'null' ? null
  : spec.type === 'number' ? Number(spec.value) : spec.type === 'string' ? spec.value : BigInt(spec.value);
const entries = { processAddCheckpoint: (bytes, settings) => processAddCheckpoint(bytes.toString('utf8'), settings),
  processAddCheckpointBytes };
const settings = (at, latest, sign) => ({ ...witness, at, latest, sign,
  logKeys: origin => origin === vector.log.origin ? logKeys : null });

// The time a caller recovers from an existing monitor checkpoint.
function storedTimestamp(monitorNote) {
  const hint = mlDsa87KeyID(witness.name, witness.publicKey);
  const own = parseMonitorCheckpointEnvelope(monitorNote).signatures
    .filter(item => item.name === witness.name && item.keyID.equals(hint));
  assert.equal(own.length, 1);
  return own[0].signature.readBigUInt64BE(0);
}

for (const [entry, call] of Object.entries(entries)) for (const item of vector.cases) {
  test(`${item.id}: ${entry}`, () => {
    let reads = 0, signerCalls = 0;
    // A later getter value and a change made by the signer must not reach the record.
    let time = timeOf(item.stateTimestamp);
    const state = { size: BigInt(item.stateSize), ...(item.stateSize === 0 ? {} : { root: root(item.stateSize) }),
      get timestamp() { reads++; const value = time; time = 1n; return value; } };
    const response = item.response === null ? null : raw(vector.responses[item.response]);
    const run = () => call(requests[item.request], settings(item.at, () => state,
      () => { signerCalls++; time = 2n; return signatureOf(response); }));
    if (!item.expected.startsWith('HTTP_')) assert.throws(run, { code: item.expected });
    else {
      const result = run();
      assert.equal(result.status, Number(item.expected.slice(5)));
      if (result.status === 200) {
        assert.deepEqual(Buffer.from(result.body), response);
        assert.equal(result.record.timestamp, BigInt(item.at));
        assert.equal(result.record.previousTimestamp, BigInt(item.stateTimestamp.value));
        assert.equal(storedTimestamp(result.record.monitorNote), result.record.timestamp);
      } else {
        assert.equal(result.record, undefined);
        assert.equal(result.body, result.status === 409 ? `${item.stateSize}\n` : '');
      }
    }
    assert.equal(reads, item.timestampReads);
    assert.equal(signerCalls, item.signerCalls);
  });
}

function atomicCommit(current, record) {
  if (current.origin !== record.origin || current.size !== record.previousSize || !current.root.equals(record.previousRoot) ||
      current.timestamp !== record.previousTimestamp) return false;
  Object.assign(current, { size: record.size, root: Buffer.from(record.root), timestamp: record.timestamp });
  return true;
}

for (const item of vector.commitCases) {
  test(item.id, () => {
    const current = { origin: vector.log.origin, size: BigInt(item.stateSize), root: root(item.stateSize),
      timestamp: BigInt(item.stateTimestamp) };
    const attempt = candidate => processAddCheckpoint(requests[candidate.request].toString('utf8'),
      settings(candidate.at, () => ({ ...current }), () => signatureOf(raw(vector.responses[candidate.response]))));
    const results = item.candidates.map(attempt);
    results.forEach((result, index) => {
      assert.equal(result.status, 200);
      assert.deepEqual(Buffer.from(result.body), raw(vector.responses[item.candidates[index].response]));
    });
    let previous = current.timestamp;
    item.order.forEach((index, step) => {
      assert.equal(atomicCommit(current, results[index].record), item.committed[step]);
      assert(current.timestamp >= previous);
      previous = current.timestamp;
    });
    assert.equal(current.size, BigInt(item.finalSize));
    assert.equal(current.timestamp, BigInt(item.finalTimestamp));
    // A discarded candidate is computed again from the new state: a later time succeeds, an earlier one does not.
    if (item.expected === 'DISCARDED') {
      const last = item.candidates[item.order.at(-1)];
      if (BigInt(last.at) < current.timestamp) assert.throws(() => attempt(last), { code: 'ADD_CHECKPOINT_CLOCK' });
      else assert.equal(atomicCommit(current, attempt(last).record), true);
    }
  });
}

test('real POST: a clock behind the recorded time is a server fault and a later time succeeds', async () => {
  const later = vector.cases.find(item => item.id === 'witness-time-growth-later');
  const response = raw(vector.responses[later.response]);
  const recorded = BigInt(later.stateTimestamp.value);
  let at = Number(recorded) - 1, signerCalls = 0;
  const faults = [];
  let state = { size: 7n, root: root(7), timestamp: recorded };
  const server = createServer(async (incoming, outgoing) => {
    const chunks = [];
    for await (const chunk of incoming) chunks.push(chunk);
    try {
      const result = processAddCheckpointBytes(Buffer.concat(chunks), settings(at, () => state,
        () => { signerCalls++; return signatureOf(response); }));
      if (result.status === 200) state = result.record;
      outgoing.writeHead(result.status);
      outgoing.end(result.body);
    } catch (error) {
      faults.push(error.code);
      outgoing.writeHead(500);
      outgoing.end();
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const post = () => postAddCheckpoint(`http://127.0.0.1:${server.address().port}/`, requests.extend.toString('utf8'),
      { ...witness, at: later.at });
    await assert.rejects(post(), { code: 'ADD_CHECKPOINT_HTTP_STATUS', status: 500 });
    assert.deepEqual([faults, signerCalls, state.size], [['ADD_CHECKPOINT_CLOCK'], 0, 7n]);
    at = later.at;
    assert.equal((await post()).timestamp, BigInt(later.at));
    assert.deepEqual([signerCalls, state.size, state.timestamp], [1, 13n, BigInt(later.at)]);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
