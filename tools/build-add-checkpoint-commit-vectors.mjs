// Freeze add-checkpoint requests at a witness whose state is in a store that answers later,
// with a fixed order of the store calls. All signatures are ML-DSA-87, and the private keys
// are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { expectedOf, runCase } from '../reference/add-checkpoint-commit-fixtures.mjs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { buildTree, sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { consistencyProofFromTiles, requiredTiles } from '../reference/tlog-tiles.mjs';

const at = 1700000100, before = at - 60, later = at + 5;
const vector = {
  schemaVersion: 1,
  scope: 'The order of compare, durable write and answer for add-checkpoint at an experimental ML-DSA-87 witness',
  source: { witness: 'c2spWitness' },
  at, recordPrefixAscii: 'certconcord-commit-', keys: {}, checkpoints: {}, requests: {}, lines: {}, cases: [],
};
const pairs = {};
for (const [id, name] of [['log', null], ['witness', 'witness.example/commit'], ['witness-old', 'witness.example/commit']]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { ...(name && { name }), algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
const cosign = (key, input) => sign(null, input, { key: pairs[key].privateKey, context: Buffer.alloc(0) });
const lineOf = (name, keyID, timestamp, signature) => {
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  return `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n`;
};
const trees = {};
for (const [id, origin, size, changed] of [['n0', 'log.example/a', 0], ['n5', 'log.example/a', 5], ['n7', 'log.example/a', 7], ['n13', 'log.example/a', 13], ['n13-other', 'log.example/a', 13, { 9: 'certconcord-commit-other-9' }],
  ['n20', 'log.example/a', 20], ['b5', 'log.example/b', 5], ['b7', 'log.example/b', 7], ['x7', 'other.example/x', 7]]) {
  const tree = { kind: 'records', size: String(size), ...(changed && { changed }) };
  trees[id] = buildTree(vector.recordPrefixAscii, tree);
  vector.checkpoints[id] = { origin, size: String(size), tree, rootHex: trees[id].root.toString('hex') };
}
// A request from size `old` of the tree that the checkpoint extends.
const request = (id, old, checkpoint, edit = text => text) => {
  const { origin, size } = vector.checkpoints[checkpoint], { root, read } = trees[checkpoint];
  const proof = old === 0 || old >= Number(size) ? [] : consistencyProofFromTiles({ size: BigInt(size), root }, BigInt(old),
    new Map(requiredTiles(BigInt(size), 0n, BigInt(old)).map(({ path }) => [path, read(path)]))).proof;
  const signature = cosign('log', subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root, timestamp: BigInt(before) }));
  vector.requests[id] = { old: String(old), checkpoint, text: edit(`old ${old}\n${proof.map(hash => hash.toString('base64') + '\n').join('')}\n${origin}\n${size}\n${root.toString('base64')}\n\n${
    lineOf(origin, mlDsa87C2spKeyID(origin, pairs.log.publicKey), before, signature)}`) };
};
request('0-n0', 0, 'n0'); request('0-n5', 0, 'n5'); request('0-n7', 0, 'n7'); request('5-n5', 5, 'n5'); request('5-n7', 5, 'n7'); request('5-n13', 5, 'n13');
request('5-n13-other', 5, 'n13-other'); request('5-n20', 5, 'n20'); request('7-n13', 7, 'n13'); request('13-n13', 13, 'n13'); request('0-b7', 0, 'b7'); request('5-b7', 5, 'b7');
request('0-x7', 0, 'x7'); request('7-n5', 7, 'n5');
request('no-old-line', 5, 'n7', text => text.slice(6));
request('changed-log-signature', 5, 'n7', text => text.slice(0, -9) + (text.at(-9) === 'A' ? 'B' : 'A') + text.slice(-8));
request('changed-proof', 5, 'n7', text => text.slice(0, 6) + (text[6] === 'A' ? 'B' : 'A') + text.slice(7));

// Each witness line is made once and used by every case that signs the same octets.
const stored = new Map();
for (const [checkpoint, { origin, size, rootHex }] of Object.entries(vector.checkpoints)) for (const key of ['witness', 'witness-old']) for (const timestamp of [at, later]) {
  const { name } = vector.keys[key], input = subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  stored.set(`${key} ${sha(input)}`, { id: `${checkpoint}-${key}-${timestamp - at}`, line: { key, checkpoint, timestamp: String(timestamp) }, name });
}
const signer = (key, input) => {
  const entry = stored.get(`${key} ${sha(input)}`);
  assert.ok(entry, 'unplanned signature input');
  entry.signature ??= cosign(key, input);
  vector.lines[entry.id] ??= { ...entry.line, text: lineOf(entry.name, mlDsa87KeyID(entry.name, pairs[key].publicKey), entry.line.timestamp, entry.signature) };
  return entry.signature;
};
const n5 = [['n5', before]];
// `calls` is the number of signer calls and `sizes` the sizes in the order of the writes.
const add = async (id, initial, requests, steps, expected, calls, sizes) => {
  const definition = { id: 'add-checkpoint-commit-' + id, initial,
    requests: Object.fromEntries(Object.entries(requests).map(([key, value]) => [key, typeof value === 'string' ? { request: value } : value])), steps };
  const outcome = await runCase(vector, definition, signer);
  assert.deepEqual([expectedOf(outcome), Object.values(outcome.signerCalls), outcome.history.map(({ size }) => Number(size))], [expected, calls, sizes], id);
  vector.cases.push({ ...definition, expected, ...outcome });
};
const one = request => ({ a: request }), two = (a, b) => ({ a, b });

await add('growth', n5, one('5-n7'), ['a read', 'a replace'], '200', [1], [7]);
await add('first-record', [], one('0-n7'), ['a read', 'a replace'], '200', [1], [7]);
await add('first-record-is-the-empty-tree', [], one('0-n0'), ['a read', 'a replace'], '200', [1], [0]);
await add('growth-from-the-empty-tree', [['n0', before]], one('0-n7'), ['a read', 'a replace'], '200', [1], [7]);
await add('refresh', n5, one('5-n5'), ['a read', 'a replace'], '200', [1], [5]);
await add('time-is-read-after-the-record', n5, one('5-n7'), [`time ${later}`, 'a read', 'a replace'], '200', [1], [7]);

await add('no-old-line', n5, one('no-old-line'), [], '400', [0], []);
await add('unknown-log', [], one('0-x7'), [], '404', [0], []);
await add('changed-log-signature', n5, one('changed-log-signature'), [], '403', [0], []);
await add('old-size-above-the-checkpoint', n5, one('7-n5'), [], '400', [0], []);
await add('other-old-size', [['n13', before]], one('5-n20'), ['a read'], '409_13', [0], []);
await add('old-size-without-a-record', [], one('5-n7'), ['a read'], '409_0', [0], []);
await add('changed-proof', n5, one('changed-proof'), ['a read'], '422', [0], []);

const interleaved = ['a read', 'b read', 'a replace', 'b replace', 'b read'];
await add('two-sizes-larger-first', n5, two('5-n13', '5-n7'), interleaved, '200_AND_409_13', [1, 1], [13]);
await add('two-sizes-smaller-first', n5, two('5-n7', '5-n13'), interleaved, '200_AND_409_7', [1, 1], [7]);
await add('client-continues-after-the-conflict', n5, { a: '5-n7', b: '5-n13', c: '7-n13' }, [...interleaved, 'c read', 'c replace'], '200_AND_409_7_AND_200', [1, 1, 1], [7, 13]);
await add('two-inconsistent-trees', n5, two('5-n13', '5-n13-other'), interleaved, '200_AND_409_13', [1, 1], [13]);
await add('two-inconsistent-trees-other-first', n5, two('5-n13-other', '5-n13'), interleaved, '200_AND_409_13', [1, 1], [13]);
await add('requests-one-after-the-other', n5, two('5-n7', '7-n13'), ['a read', 'a replace', 'b read', 'b replace'], '200_AND_200', [1, 1], [7, 13]);
await add('same-growth-twice', n5, two('5-n7', '5-n7'), interleaved, '200_AND_409_7', [1, 1], [7]);
await add('same-first-request-twice', [], two('0-n7', '0-n7'), interleaved, '200_AND_409_7', [1, 1], [7]);
await add('two-first-requests', [], two('0-n5', '0-n7'), interleaved, '200_AND_409_5', [1, 1], [5]);
await add('first-empty-tree-twice', [], two('0-n0', '0-n0'), ['a read', 'b read', 'a replace', 'b replace', `time ${later}`, 'b read', 'b replace'], '200_AND_200', [1, 2], [0, 0]);
await add('two-refreshes', n5, two('5-n5', '5-n5'), ['a read', 'b read', 'a replace', 'b replace', `time ${later}`, 'b read', 'b replace'], '200_AND_200', [1, 2], [5, 5]);
// The later refresh is stored first. The size and the root are equal, only the time differs.
await add('refresh-with-an-earlier-time-comes-second', n5, two('5-n5', '5-n5'), ['a read', `time ${later}`, 'b read', 'b replace', 'a replace', 'a read', 'a replace'], '200_AND_200', [2, 1], [5, 5]);
await add('refresh-then-growth', n5, two('5-n5', '5-n7'), ['a read', 'b read', 'a replace', 'b replace', 'b read', 'b replace'], '200_AND_200', [1, 2], [5, 7]);
await add('three-requests-the-middle-one-first', n5, { a: '5-n7', b: '5-n13', c: '5-n20' }, ['a read', 'b read', 'c read', 'b replace', 'a replace', 'c replace', 'a read', 'c read'], '409_13_AND_200_AND_409_13', [1, 1, 1], [13]);
await add('two-logs', [['n5', before], ['b5', before]], two('5-n7', '5-b7'), ['a read', 'b read', 'a replace', 'b replace'], '200_AND_200', [1, 1], [7, 7]);
await add('first-record-of-another-log', n5, one('0-b7'), ['a read', 'a replace'], '200', [1], [7]);

const both = request => ({ request, bothKeys: true });
await add('two-keys', n5, one(both('5-n7')), ['a read', 'a replace'], '200', [2], [7]);
await add('two-keys-lose-the-comparison', n5, two('5-n13', both('5-n7')), interleaved, '200_AND_409_13', [1, 2], [13]);
await add('two-keys-store-fails', n5, one(both('5-n7')), ['a read', 'a replace throw'], 'ADD_CHECKPOINT_STORE', [2], []);

const store = 'ADD_CHECKPOINT_STORE';
await add('read-fails', n5, one('5-n7'), ['a read throw'], store, [0], []);
await add('replace-fails', n5, one('5-n7'), ['a read', 'a replace throw'], store, [1], []);
await add('replace-returns-no-value', n5, one('5-n7'), ['a read', 'a replace no-value'], store, [1], []);
await add('replace-writes-and-returns-one', n5, one('5-n7'), ['a read', 'a replace write-then-one'], store, [1], [7]);
await add('replace-writes-and-fails-then-the-client-repeats', n5, { a: '5-n13', b: '5-n13', c: '13-n13' },
  ['a read', 'a replace write-then-throw', 'b read', `time ${later}`, 'c read', 'c replace'], `${store}_AND_409_13_AND_200`, [1, 0, 1], [13, 13]);
await add('replace-writes-and-fails-then-another-tree', n5, two('5-n13', '5-n13-other'), ['a read', 'a replace write-then-throw', 'b read'], `${store}_AND_409_13`, [1, 0], [13]);
await add('second-read-fails', n5, two('5-n7', '5-n13'), [...interleaved.slice(0, 4), 'b read throw'], `200_AND_${store}`, [1, 1], [7]);
for (const fault of ['other-origin', 'short-root', 'number-size', 'zero-time', 'zero-size-other-root', 'no-value'])
  await add('read-returns-' + fault, n5, one('5-n7'), [`a read ${fault}`], store, [0], []);

const again = (count, read) => Array.from({ length: count }, () => [read, 'b replace']).flat();
await add('old-record-four-times', n5, two('5-n7', '5-n13'), ['b read', 'a read', 'a replace', 'b replace', ...again(3, 'b read old')], '200_AND_ADD_CHECKPOINT_BUSY', [1, 4], [7]);
await add('one-attempt', n5, { a: '5-n7', b: { request: '5-n13', attempts: 1 } }, ['a read', 'b read', 'a replace', 'b replace'], '200_AND_ADD_CHECKPOINT_BUSY', [1, 1], [7]);
await add('fourth-attempt-succeeds', n5, two('5-n5', '5-n7'), ['b read', 'a read', 'a replace', 'b replace', ...again(2, 'b read old'), 'b read', 'b replace'], '200_AND_200', [1, 4], [5, 7]);
await add('clock-behind-the-record', [['n5', later]], one('5-n7'), ['a read'], 'ADD_CHECKPOINT_CLOCK', [0], []);
await add('clock-moves-back-between-attempts', [['n5', before]], two('5-n5', '5-n7'), [`time ${later}`, 'a read', 'b read', 'a replace', 'b replace', `time ${at}`, 'b read'], '200_AND_ADD_CHECKPOINT_CLOCK', [1, 1], [5]);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/add-checkpoint-commit.json', import.meta.url), text);
console.log('add-checkpoint commit vectors', vector.cases.length, sha(text), text.length);
