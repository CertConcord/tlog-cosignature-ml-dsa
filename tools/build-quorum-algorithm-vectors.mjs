import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mock } from 'node:test';
import { verifierKey } from '../reference/key-rotation-fixtures.mjs';
import { checkpointBody, runCase } from '../reference/quorum-algorithm-fixtures.mjs';
import { subtreeInput } from '../reference/extension.mjs';
import { joinedHash, leafHash } from '../reference/tlog-tiles.mjs';

const origin = 'log.example/quorum-algorithm', at = 1700000100, maxFutureSkew = 30;
const record = 'quorum algorithm', nextRecord = 'quorum algorithm next';
const leaf = leafHash(Buffer.from(record));
const rootHex = leaf.toString('hex');
const largerRootHex = joinedHash(leaf, leafHash(Buffer.from(nextRecord))).toString('hex');
const emptyRoot = createHash('sha256').digest('hex');
const vector = {
  schemaVersion: 1, origin, at, maxFutureSkew, record, nextRecord,
  keys: {}, lines: {}, subtreeSignatures: {},
  checkpoints: { empty: { size: 0, rootHex: emptyRoot }, one: { size: 1, rootHex },
    two: { size: 2, rootHex: largerRootHex }, crowded: { size: 1, rootHex, extension: 1042000 } },
  policies: {
    only44: { witnessIds: ['a'], quorum: 'a' },
    mixed: { witnessIds: ['a', 'b'], groups: ['group both all a b'], quorum: 'both' },
    either: { witnessIds: ['a', 'b'], groups: ['group either any a b'], quorum: 'either' },
    nested: { witnessIds: ['a', 'b', 'c'], groups: ['group first all a b', 'group second all c', 'group outer any first second'], quorum: 'outer' },
    kept: { witnessIds: ['a', 'b', 'c'], quorum: 'c' },
    none: { witnessIds: ['a', 'b'], quorum: 'none' },
    choose: { witnessIds: ['c', 'a', 'b'], groups: ['group either any a b'], quorum: 'either' },
  },
  notes: {
    empty: { checkpoint: 'empty', lines: ['log-empty'] },
    unsignedByWitness: { lines: ['log'] },
    largerUnsignedByWitness: { checkpoint: 'two', lines: ['log-two'] },
    fresh: { lines: ['log', 'a'] },
    future: { lines: ['log', 'a-future'] },
    stale: { lines: ['log', 'a-stale'] },
    bad: { lines: ['log', 'a-bad'] },
    short: { lines: ['log', 'a-short'] },
    zero: { lines: ['log', 'a-zero'] },
    mixed: { lines: ['log', 'a', 'b'] },
    oneSpace: { lines: ['log'], fill: 62 },
    oneSpaceKept: { lines: ['log', 'c'], fill: 61 },
    crowdedA: { checkpoint: 'crowded', lines: ['log-crowded', 'a'] },
    crowdedB: { checkpoint: 'crowded', lines: ['log-crowded', 'b'] },
    onlyA: { lines: ['log', 'a'] },
    onlyB: { lines: ['log', 'b'] },
    unlisted: { lines: ['log'], fill: 63 },
  },
  cases: [],
};

const pairs = {};
for (const [id, algorithm] of Object.entries({ log: 'ed25519', a: 'ml-dsa-44', b: 'ml-dsa-87', c: 'ml-dsa-87' })) {
  const name = id === 'log' ? origin : `witness.example/${id}`;
  const { publicKey, privateKey } = generateKeyPairSync(algorithm);
  vector.keys[id] = verifierKey({ role: id === 'log' ? 'log' : 'witness', name, algorithm,
    spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') });
  pairs[id] = privateKey;
}
function line(key, payload) {
  const [name, hint] = vector.keys[key].split('+');
  return `— ${name} ${Buffer.concat([Buffer.from(hint, 'hex'), payload]).toString('base64')}\n`;
}
for (const [id, checkpoint] of Object.entries({ log: 'one', 'log-empty': 'empty', 'log-two': 'two', 'log-crowded': 'crowded' })) {
  vector.lines[id] = line('log', sign(null, Buffer.from(checkpointBody(vector, checkpoint)), pairs.log));
}
function witness(key, timestamp) {
  const name = vector.keys[key].split('+')[0];
  return sign(null, subtreeInput({ name, origin, end: 1n, root: Buffer.from(rootHex, 'hex'), timestamp }), pairs[key]);
}
function payload(key, at) {
  const timestamp = Buffer.alloc(8);
  timestamp.writeBigUInt64BE(BigInt(at));
  return Buffer.concat([timestamp, witness(key, at)]);
}
for (const [id, stamp] of Object.entries({ a: at, 'a-future': at + 31, 'a-stale': at - 11, 'a-zero': 0, b: at, c: at })) {
  const key = id[0];
  vector.lines[id] = line(key, payload(key, stamp));
}
const bad = payload('a', at);
bad[8] ^= 1;
vector.lines['a-bad'] = line('a', bad);
vector.lines['a-short'] = line('a', payload('a', at).subarray(0, -1));
for (const name of ['a', 'b']) vector.subtreeSignatures[name] = witness(name, 0).toString('base64');

async function add(id, input) {
  const item = { id: 'quorum-algorithm-' + id, ...input };
  try {
    const { expected, ...result } = await runCase(vector, item, mock);
    vector.cases.push({ ...item, expected, result });
  } finally {
    mock.restoreAll();
  }
}
async function modes(id, call, policy, input = {}) {
  await add(id + '-default', { call, policy, ...input });
  await add(id + '-open', { call, policy, ...input, settings: { countMlDsa44: true } });
}
await modes('parse', 'parseTlogPolicy', 'only44');
for (const [id, value] of Object.entries({ false: false, number: 1, zero: 0, string: 'true', null: null, array: [], object: {} })) {
  await add(`parse-${id}`, { call: 'parseTlogPolicy', policy: 'only44', settings: { countMlDsa44: value } });
}
await add('parse-invalid-setting-before-bytes', { call: 'parseTlogPolicy', policy: 'only44', badPolicy: true, settings: { countMlDsa44: 1 } });
await add('parse-invalid-bytes', { call: 'parseTlogPolicy', policy: 'only44', badPolicy: true });
for (const note of ['fresh', 'future', 'stale', 'bad', 'short', 'zero']) {
  await modes('checkpoint-' + note, 'verifyCheckpointPolicy', 'only44', { note, maxAge: 10 });
}
await modes('checkpoint-mixed', 'verifyCheckpointPolicy', 'either', { note: 'mixed' });
for (const call of ['collectSubtreeSignatures', 'verifySubtreeSignatures']) {
  await modes(call === 'collectSubtreeSignatures' ? 'subtree-collect' : 'subtree-verify', call, 'mixed',
    { note: 'mixed', signatures: ['a', 'b'] });
}
await modes('collect', 'collectWitnessLines', 'only44', { note: 'unsignedByWitness', responses: ['a'] });
await modes('collect-all-space', 'collectWitnessLines', 'either', { note: 'unsignedByWitness', responses: ['a', 'b'] });
await modes('collect-space', 'collectWitnessLines', 'either', { note: 'oneSpace', responses: ['a', 'b'] });
await modes('collect-keep-space', 'collectWitnessLines', 'kept', { note: 'oneSpaceKept', responses: ['a', 'b'], keepLines: true });
await modes('publish', 'publishCheckpoint', 'only44', { note: 'fresh' });
await modes('publish-larger-without-quorum', 'publishCheckpoint', 'only44', { stored: 'fresh', note: 'largerUnsignedByWitness' });
// The stored line is after the limit now and counts later, if its key can count.
await modes('publish-later-quorum', 'publishCheckpoint', 'only44', { stored: 'future', note: 'largerUnsignedByWitness' });
await modes('publish-join-space', 'publishCheckpoint', 'none', { stored: 'crowdedA', note: 'crowdedB' });
await modes('intersection-unreachable', 'quorumIntersection', 'mixed');
await modes('intersection-drop-group', 'quorumIntersection', 'nested');
await modes('intersection-size', 'quorumIntersection', 'either');
// The shortest set of lines that names a quorum holds a line that does not count.
await modes('collect-space-shortest', 'collectWitnessLines', 'choose', { note: 'oneSpace', responses: ['a', 'b', 'c'] });
// A line of the policy that does not count still comes before the line of an unlisted key.
await modes('publish-join-unlisted', 'publishCheckpoint', 'none', { stored: 'onlyA', note: 'unlisted' });
await modes('publish-join-order', 'publishCheckpoint', 'none', { stored: 'onlyB', note: 'onlyA' });
await modes('intersection-none', 'quorumIntersection', 'none');
await modes('compare-checkpoints', 'compareCheckpoints', 'only44', { stored: 'fresh', note: 'fresh' });
await modes('compare-views', 'compareWitnessViews', 'only44', { stored: 'empty', note: 'fresh' });
await modes('proof', 'verifyTlogProof', 'only44', { note: 'fresh' });
await modes('renew-previous', 'renewTlogProof', 'only44', { nextPolicy: 'none', note: 'fresh', next: 'mixed' });
await modes('renew-next', 'renewTlogProof', 'none', { nextPolicy: 'only44', note: 'mixed', next: 'fresh' });

writeFileSync(process.argv[2] ?? 'vectors/quorum-algorithm.json', JSON.stringify(vector, null, 1) + '\n', { flag: 'wx' });
