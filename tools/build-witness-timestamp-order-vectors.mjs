// Freeze add-checkpoint outcomes against the time of the witness's latest cosignature.
// Every request comes from an existing vector; only ML-DSA-87 witness responses are signed here.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpoint } from '../reference/add-checkpoint.mjs';

const read = name => readFileSync(new URL(`../vectors/${name}`, import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const addBytes = read('add-checkpoint.json'), zeroBytes = read('add-zero-root-storage.json'), liveBytes = read('subtree-live-sign.json');
const add = JSON.parse(addBytes), zero = JSON.parse(zeroBytes), live = JSON.parse(liveBytes);
const witnessPrivate = createPrivateKey({ key: Buffer.from(live.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const witnessPublic = createPublicKey(witnessPrivate);
assert.equal(witnessPublic.export({ format: 'der', type: 'spki' }).toString('hex'), add.witness.spkiHex);
assert.equal(zero.origin, add.log.origin);
// The two source vectors sign for one origin with different log keys; both are admitted.
const logSpkis = [add.log.ed25519SpkiHex, zero.log.spkiHex];
const logKeys = logSpkis.map(hex => ({ name: add.log.origin,
  publicKey: createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' }) }));
const fromAdd = id => Buffer.from(add.cases.find(item => item.id === id).wireUtf8Hex, 'hex');
const wires = {
  empty: Buffer.from(zero.wires.canonical.utf8Hex, 'hex'),
  emptyWrongRoot: Buffer.from(zero.wires.wrong.utf8Hex, 'hex'),
  first: fromAdd('add-first-cosign-0-to-7'),
  extend: fromAdd('add-extend-7-to-13'),
  refresh: fromAdd('add-equal-size-13'),
  staleOldSize: fromAdd('add-stale-old-size'),
  badProof: fromAdd('add-bad-proof-byte'),
  oldAboveSize: fromAdd('add-old-greater-than-size'),
  malformed: fromAdd('add-old-size-leading-zero'),
  unknownOrigin: fromAdd('add-unknown-origin'),
  failingLogSignature: fromAdd('add-failing-log-signature'),
};
const T = add.witness.at;
const big = value => ({ type: 'bigint', value: String(value) });
const missing = { type: 'missing' };
const max = 2n ** 64n - 1n;
const CLOCK = 'ADD_CHECKPOINT_CLOCK', POLICY = 'ADD_CHECKPOINT_POLICY';
// [id, request, state size, state timestamp, at, expected]
const rows = [
  ['growth-later', 'extend', 7, big(T), T + 1, 'HTTP_200'],
  ['growth-equal', 'extend', 7, big(T), T, 'HTTP_200'],
  ['growth-one-second-earlier', 'extend', 7, big(T), T - 1, CLOCK],
  ['growth-one-hour-earlier', 'extend', 7, big(T), T - 3600, CLOCK],
  ['refresh-later', 'refresh', 13, big(T), T + 1, 'HTTP_200'],
  ['refresh-equal', 'refresh', 13, big(T), T, 'HTTP_200'],
  ['refresh-one-second-earlier', 'refresh', 13, big(T), T - 1, CLOCK],
  ['never-cosigned-first-growth', 'first', 0, big(0), T, 'HTTP_200'],
  ['never-cosigned-empty-tree', 'empty', 0, big(0), T, 'HTTP_200'],
  ['empty-tree-refresh-later', 'empty', 0, big(T), T + 1, 'HTTP_200'],
  ['empty-tree-refresh-earlier', 'empty', 0, big(T), T - 1, CLOCK],
  ['empty-tree-growth-later', 'first', 0, big(T), T + 1, 'HTTP_200'],
  ['empty-tree-growth-equal', 'first', 0, big(T), T, 'HTTP_200'],
  ['empty-tree-growth-earlier', 'first', 0, big(T), T - 1, CLOCK],
  ['fast-clock-before-recorded-time', 'extend', 7, big(T + 31536000), T, CLOCK],
  ['fast-clock-at-recorded-time', 'extend', 7, big(T + 31536000), T + 31536000, 'HTTP_200'],
  ['state-time-u64-maximum', 'extend', 7, big(max), T, CLOCK],
  ['earlier-malformed-request', 'malformed', 7, big(T), T - 1, 'HTTP_400'],
  ['earlier-old-above-size', 'oldAboveSize', 13, big(T), T - 1, 'HTTP_400'],
  ['earlier-failing-log-signature', 'failingLogSignature', 0, big(T), T - 1, 'HTTP_403'],
  ['earlier-unknown-origin', 'unknownOrigin', 0, big(T), T - 1, 'HTTP_404'],
  ['earlier-stale-old-size', 'staleOldSize', 7, big(T), T - 1, 'HTTP_409'],
  ['earlier-bad-proof', 'badProof', 13, big(T), T - 1, 'HTTP_422'],
  ['earlier-empty-tree-wrong-root', 'emptyWrongRoot', 0, big(T), T - 1, 'HTTP_422'],
  ['missing-size-7', 'extend', 7, missing, T, POLICY],
  ['missing-size-0', 'first', 0, missing, T, POLICY],
  ['zero-at-size-7', 'extend', 7, big(0), T, POLICY],
  ['null', 'extend', 7, { type: 'null' }, T, POLICY],
  ['number', 'extend', 7, { type: 'number', value: String(T) }, T, POLICY],
  ['string', 'extend', 7, { type: 'string', value: String(T) }, T, POLICY],
  ['negative-size-7', 'extend', 7, big(-1), T, POLICY],
  ['negative-size-0', 'first', 0, big(-1), T, POLICY],
  ['above-u64', 'extend', 7, big(max + 1n), T, POLICY],
  ['missing-before-conflict', 'staleOldSize', 7, missing, T, POLICY],
  ['missing-before-bad-proof', 'badProof', 13, missing, T, POLICY],
];
const beforeState = new Set(['HTTP_400', 'HTTP_403', 'HTTP_404']);
const stateTime = spec => spec.type === 'missing' ? {} : { timestamp: spec.type === 'null' ? null
  : spec.type === 'number' ? Number(spec.value) : spec.type === 'string' ? spec.value : BigInt(spec.value) };
const stateOf = (size, spec) => ({ size: BigInt(size), ...(size === 0 ? {} : { root: Buffer.from(add.roots[size], 'hex') }), ...stateTime(spec) });
const responses = {};
function run(wire, state, at) {
  let calls = 0, result;
  try {
    result = processAddCheckpoint(wires[wire].toString('utf8'), {
      name: add.witness.name, publicKey: witnessPublic, at,
      logKeys: value => value === add.log.origin ? logKeys : null,
      latest: () => state,
      sign(message) { calls++; return sign(null, message, { key: witnessPrivate, context: Buffer.alloc(0) }); },
    });
  } catch (error) { return { outcome: error.code, calls }; }
  const key = `${wire}@${at}`;
  if (result.status === 200) responses[key] ??= encoded(Buffer.from(result.body));
  return { outcome: `HTTP_${result.status}`, calls, record: result.record, key };
}
const cases = rows.map(([label, request, stateSize, stateTimestamp, at, expected]) => {
  const { outcome, calls, key } = run(request, stateOf(stateSize, stateTimestamp), at);
  assert.equal(outcome, expected, label);
  assert.equal(calls, expected === 'HTTP_200' ? 1 : 0, label);
  return { id: `witness-time-${label}`, request, stateSize, stateTimestamp, at, expected,
    timestampReads: beforeState.has(expected) ? 0 : 1, signerCalls: calls, response: expected === 'HTTP_200' ? key : null };
});

// Two candidates from one state; `order` is the commit order.
const commitRows = [
  ['refresh-later-then-earlier', 13, T, [['refresh', T + 10], ['refresh', T + 20]], [1, 0], [true, false]],
  ['refresh-earlier-then-later', 13, T, [['refresh', T + 10], ['refresh', T + 20]], [0, 1], [true, false]],
  ['refresh-equal-to-state', 13, T, [['refresh', T], ['refresh', T]], [0, 1], [true, true]],
  ['growth-behind-empty-tree-refresh', 0, T, [['empty', T + 10], ['first', T + 5]], [0, 1], [true, false]],
];
const sizeOf = { refresh: 13, empty: 0, first: 7 };
const commitCases = commitRows.map(([label, size, timestamp, list, order, committed]) => {
  const candidates = list.map(([request, at]) => {
    const { outcome, key } = run(request, stateOf(size, big(timestamp)), at);
    assert.equal(outcome, 'HTTP_200', label);
    return { request, at, response: key };
  });
  const winner = candidates[order[committed.lastIndexOf(true)]];
  return { id: `witness-time-commit-${label}`, stateSize: size, stateTimestamp: String(timestamp), candidates, order, committed,
    finalSize: sizeOf[winner.request], finalTimestamp: String(winner.at), expected: committed.at(-1) ? 'COMMITTED' : 'DISCARDED' };
});

const vector = {
  schemaVersion: 1, wireProfile: add.wireProfile,
  sources: { addCheckpointSha256: sha(addBytes), addZeroRootStorageSha256: sha(zeroBytes) },
  witness: { name: add.witness.name, spkiHex: add.witness.spkiHex },
  log: { origin: add.log.origin, ed25519SpkiHex: logSpkis },
  rootsHex: { 0: add.roots[0], 7: add.roots[7], 13: add.roots[13] },
  requests: Object.fromEntries(Object.entries(wires).map(([name, bytes]) => [name, encoded(bytes)])),
  responses, cases, commitCases,
};
writeFileSync(new URL('../vectors/witness-timestamp-order.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log(`${cases.length} exchange cases, ${commitCases.length} commit cases, ${Object.keys(responses).length} witness responses`);
