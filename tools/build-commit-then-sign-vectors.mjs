// Freeze add-checkpoint requests at a witness that stores its state before it signs, with a
// fixed order of the store and signer calls. The requests come from the add-checkpoint
// commit vectors. The witness signatures are new and ML-DSA-87 only; their private keys are
// not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, runCase, source, sourcePath } from '../reference/commit-then-sign-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';

const { at } = source, before = at - 60, later = at + 5;
const vector = {
  schemaVersion: 1,
  scope: 'The order of durable write, signature and answer for add-checkpoint at an experimental ML-DSA-87 witness',
  source: { witness: 'c2spWitness', cosignature: 'c2spCosignature' },
  sourceVectors: { [sourcePath]: sha(readFileSync(new URL(`../${sourcePath}`, import.meta.url))) },
  keys: {}, lines: {}, cases: [],
};
const pairs = {}, name = 'witness.example/then-sign', plan = new Map();
for (const key of ['witness', 'witness-old']) {
  pairs[key] = generateKeyPairSync('ml-dsa-87');
  vector.keys[key] = { name, algorithm: 'ml-dsa-87', spkiHex: pairs[key].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
  for (const [checkpoint, { origin, size, rootHex }] of Object.entries(source.checkpoints)) for (const timestamp of [at, later]) {
    const input = subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
    plan.set(`${key} ${sha(input)}`, { id: `${checkpoint}-${key}-${timestamp - at}`, key, checkpoint, timestamp, input });
  }
}
// Each line is made once. A fault can ask for the signature of another planned line.
const signer = (key, input, other) => {
  const entry = other ? [...plan.values()].find(({ id }) => id === other) : plan.get(`${key} ${sha(input)}`);
  assert.ok(entry, 'unplanned signature input');
  if (!entry.signature) {
    entry.signature = sign(null, entry.input, { key: pairs[entry.key].privateKey, context: Buffer.alloc(0) });
    const stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(BigInt(entry.timestamp));
    vector.lines[entry.id] = { key: entry.key, checkpoint: entry.checkpoint, timestamp: String(entry.timestamp),
      text: `\u2014 ${name} ${Buffer.concat([mlDsa87KeyID(name, pairs[entry.key].publicKey), stamp, entry.signature]).toString('base64')}\n` };
  }
  return { id: entry.id, signature: entry.signature };
};
const n5 = [['n5', before]];
// `sizes`, `lines` and `notes` are the writes, the signatures and the stored notes in order.
const add = async (id, initial, requests, steps, expected, sizes, lines, notes) => {
  const definition = { id: 'commit-then-sign-' + id, initial,
    requests: Object.fromEntries(Object.entries(requests).map(([key, value]) => [key, typeof value === 'string' ? { request: value } : value])), steps };
  const outcome = await runCase(vector, definition, signer);
  assert.deepEqual([expectedOf(outcome), outcome.writes.map(({ size }) => Number(size)), outcome.signed.map(({ line }) => line.replace('-witness', '')), outcome.published.filter(({ stored }) => stored).map(({ size }) => Number(size))],
    [expected, sizes, lines, notes], id);
  vector.cases.push({ ...definition, expected, ...outcome });
};
const one = request => ({ a: request }), two = (a, b) => ({ a, b }), all = id => ['read', 'replace', 'sign', 'read', 'publish'].map(kind => `${id} ${kind}`);
const FAIL = 'ADD_CHECKPOINT_SIGNER', WRONG = 'ADD_CHECKPOINT_SIGNER_SIGNATURE', STORE = 'ADD_CHECKPOINT_STORE';

await add('growth', n5, one('5-n7'), all('a'), '200', [7], ['n7-0'], [7]);
await add('first-record', [], one('0-n7'), all('a'), '200', [7], ['n7-0'], [7]);
await add('first-record-is-the-empty-tree', [], one('0-n0'), all('a'), '200', [0], ['n0-0'], [0]);
await add('refresh', n5, one('5-n5'), all('a'), '200', [5], ['n5-0'], [5]);
await add('time-is-chosen-before-the-write', n5, one('5-n7'), ['a read', `time ${later}`, 'a replace', 'a sign', 'a read', 'a publish'], '200', [7], ['n7-0'], [7]);
await add('changed-log-signature', n5, one('changed-log-signature'), [], '403', [], [], []);
await add('no-old-line', n5, one('no-old-line'), [], '400', [], [], []);
await add('changed-proof', n5, one('changed-proof'), ['a read'], '422', [], [], []);
await add('other-old-size', n5, one('7-n13'), ['a read'], '409_5', [], [], []);
await add('clock-behind-the-record', [['n5', later]], one('5-n7'), ['a read'], 'ADD_CHECKPOINT_CLOCK', [], [], []);

const race = ['a read', 'b read', 'a replace', 'b replace', 'b read', 'a sign', 'a read', 'a publish'];
await add('two-inconsistent-trees', n5, two('5-n13', '5-n13-other'), race, '200_AND_409_13', [13], ['n13-0'], [13]);
await add('two-sizes', n5, two('5-n13', '5-n7'), race, '200_AND_409_13', [13], ['n13-0'], [13]);
await add('same-request-twice', n5, two('5-n7', '5-n7'), race, '200_AND_409_7', [7], ['n7-0'], [7]);
await add('attempts-used-up', n5, { a: '5-n7', b: { request: '5-n13', attempts: 1 } }, ['a read', 'b read', 'a replace', 'b replace', 'a sign', 'a read', 'a publish'], '200_AND_ADD_CHECKPOINT_BUSY', [7], ['n7-0'], [7]);

await add('signer-answer-lost-then-another-tree', n5, { a: '5-n13', b: '5-n13-other', c: '13-n13' }, ['a read', 'a replace', 'a sign sign-then-fail', 'b read', ...all('c')], `${FAIL}_AND_409_13_AND_200`, [13, 13], ['n13-0', 'n13-0'], [13]);
await add('refresh-of-a-tree-without-a-released-signature', n5, two('5-n13', '13-n13'), ['a read', 'a replace', 'a sign fail', `time ${later}`, ...all('b')], `${FAIL}_AND_200`, [13, 13], ['n13-5'], [13]);
await add('first-record-and-the-signer-fails', [], { a: '0-n5', b: '0-n7', c: '5-n7' }, ['a read', 'a replace', 'a sign fail', 'b read', ...all('c')], `${FAIL}_AND_409_5_AND_200`, [5, 7], ['n7-0'], [7]);
await add('signature-is-short', n5, one('5-n7'), ['a read', 'a replace', 'a sign short'], WRONG, [7], ['n7-0'], []);
await add('signature-is-a-string', n5, one('5-n7'), ['a read', 'a replace', 'a sign string'], WRONG, [7], ['n7-0'], []);
await add('signature-of-another-tree', n5, one('5-n13'), ['a read', 'a replace', 'a sign other:n5-witness-0'], WRONG, [13], ['n13-0'], []);
await add('signer-does-not-answer', n5, two('5-n7', '7-n13'), ['a read', 'a replace', ...all('b')], 'WAITING_sign_AND_200', [7, 13], ['n13-0'], [13]);

await add('signer-answers-after-a-larger-tree', n5, two('5-n7', '7-n13'), ['a read', 'a replace', ...all('b'), 'a sign', 'a read'], '409_13_AND_200', [7, 13], ['n13-0', 'n7-0'], [13]);
await add('signer-answers-after-a-refresh', n5, two('5-n13', '13-n13'), ['a read', 'a replace', `time ${later}`, ...all('b'), 'a sign', 'a read', 'a publish'], '200_AND_200', [13, 13], ['n13-5', 'n13-0'], [13]);
await add('larger-tree-without-a-released-signature', n5, two('5-n7', '7-n13'), ['a read', 'a replace', 'b read', 'b replace', 'b sign fail', 'a sign', 'a read'], `409_13_AND_${FAIL}`, [7, 13], ['n7-0'], []);
await add('read-after-the-signature-fails', n5, two('5-n13', '13-n13'), ['a read', 'a replace', 'a sign', 'a read throw', ...all('b')], `${STORE}_AND_200`, [13, 13], ['n13-0', 'n13-0'], [13]);
await add('earlier-note-after-the-later-signer-fails', n5, two('5-n7', '7-n13'), ['a read', 'a replace', 'a sign', 'a read', 'b read', 'b replace', 'b sign fail', 'a publish'], `200_AND_${FAIL}`, [7, 13], ['n7-0'], [7]);
await add('notes-in-order', n5, two('5-n7', '7-n13'), ['a read', 'a replace', 'a sign', 'a read', 'b read', 'b replace', 'b sign', 'b read', 'a publish', 'b publish'], '200_AND_200', [7, 13], ['n7-0', 'n13-0'], [7, 13]);
await add('smaller-note-comes-last', n5, two('5-n7', '7-n13'), ['a read', 'a replace', 'a sign', 'a read', ...all('b'), 'a publish'], '200_AND_200', [7, 13], ['n7-0', 'n13-0'], [13]);
await add('refresh-note-comes-before-the-earlier-one', n5, two('5-n13', '13-n13'), ['a read', 'a replace', 'a sign', 'a read', `time ${later}`, ...all('b'), 'a publish'], '200_AND_200', [13, 13], ['n13-0', 'n13-5'], [13]);
await add('notes-of-two-logs', [['n5', before], ['b5', before]], two('5-n13', '5-b7'), [...all('a'), ...all('b')], '200_AND_200', [13, 7], ['n13-0', 'b7-0'], [13, 7]);
await add('publish-fails', n5, one('5-n7'), ['a read', 'a replace', 'a sign', 'a read', 'a publish throw'], '200', [7], ['n7-0'], []);
await add('publish-returns-one', n5, one('5-n7'), ['a read', 'a replace', 'a sign', 'a read', 'a publish write-then-one'], '200', [7], ['n7-0'], [7]);

const both = request => ({ request, bothKeys: true });
await add('two-keys', n5, one(both('5-n7')), ['a read', 'a replace', 'a sign', 'a sign-old', 'a read', 'a publish'], '200', [7], ['n7-0', 'n7-old-0'], [7]);
await add('two-keys-and-a-larger-tree-before-the-old-one', n5, two(both('5-n7'), '7-n13'), ['a read', 'a replace', 'a sign', ...all('b'), 'a sign-old', 'a read'], '409_13_AND_200', [7, 13], ['n7-0', 'n13-0', 'n7-old-0'], [13]);
await add('two-keys-the-old-one-fails', n5, two(both('5-n7'), both('7-n13')), ['a read', 'a replace', 'a sign', 'a sign-old fail', 'b read', 'b replace', 'b sign', 'b sign-old', 'b read', 'b publish'], `${FAIL}_AND_200`, [7, 13], ['n7-0', 'n13-0', 'n13-old-0'], [13]);
await add('two-keys-the-new-one-fails', n5, one(both('5-n7')), ['a read', 'a replace', 'a sign fail'], FAIL, [7], [], []);
await add('two-keys-lose-the-comparison', n5, two('5-n13', both('5-n7')), race, '200_AND_409_13', [13], ['n13-0'], [13]);

await add('read-fails', n5, one('5-n7'), ['a read throw'], STORE, [], [], []);
await add('replace-fails', n5, one('5-n7'), ['a read', 'a replace throw'], STORE, [], [], []);
await add('replace-writes-and-fails', n5, { a: '5-n13', b: '5-n13-other', c: '13-n13' }, ['a read', 'a replace write-then-throw', 'b read', ...all('c')], `${STORE}_AND_409_13_AND_200`, [13, 13], ['n13-0'], [13]);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/commit-then-sign.json', import.meta.url), text);
console.log('commit-then-sign vectors', vector.cases.length, Object.keys(vector.lines).length, sha(text), text.length);
