// Freeze checks of a restored witness record against checkpoints that the witness cosigned.
// Trees, log lines and the ML-DSA-44 and Ed25519 lines are stored in earlier vector files. New
// signatures are ML-DSA-87 only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { checkpointOf, expectedOf, runCase, sourceVectors } from '../reference/witness-restore-fixtures.mjs';

const at = 1700000100, name = 'witness.example/restore', size1 = '452bf6ca2d3933d7159566709add27ef16427e04526dec82a1141149e187bb4b';
const vector = {
  schemaVersion: 1,
  scope: 'The stored record of a witness after a restore, compared with checkpoints that the witness cosigned',
  source: { witness: 'c2spWitness', cosignature: 'c2spCosignature', tiles: 'c2spTiles', signedNote: 'c2spNote' },
  sourceVectors,
  // The text of `none` and `one` is in tlog-policy.json.
  checkpoints: Object.fromEntries(['none', 'one'].map(id => [id, { origin: 'extension.example/log', size: 1, rootHex: size1 }])),
  keys: {}, lines: {}, cases: [],
};
const pairs = {};
for (const id of ['w', 'w-old', 'w-other']) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role: 'witness', name: id === 'w-other' ? 'witness.example/other' : name, algorithm: 'ml-dsa-87',
    spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
// Times are written as seconds after `at`.
function line(key, checkpoint, after, { id = `${key}-${checkpoint}-${after}`, damaged = false, timestamp = at + after } = {}) {
  const { name } = vector.keys[key], tree = checkpointOf(vector, checkpoint), stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: tree.origin, start: 0n, end: BigInt(tree.size), root: Buffer.from(tree.rootHex, 'hex'), timestamp: BigInt(timestamp) }), pairs[key].privateKey);
  if (damaged) signature[100] ^= 1;
  vector.lines[id] = { key, checkpoint, timestamp, ...(damaged && { damaged }),
    text: `\u2014 ${name} ${Buffer.concat([mlDsa87KeyID(name, pairs[key].publicKey), stamp, signature]).toString('base64')}\n` };
}
for (const [checkpoint, ...times] of [['a300', 0, 60], ['a303', 10, 50], ['a305', 20], ['a600', 30], ['x303', 10], ['x305', 20], ['y305', 20],
  ['x600', 30], ['e256', 0], ['e512', 10], ['empty', 0], ['empty-other-root', 0], ['other-log', 10], ['none', 10]])
  for (const after of times) line('w', checkpoint, after);
for (const [checkpoint, after] of [['a300', 0], ['a303', 10], ['a305', 25], ['x305', 20]]) line('w-old', checkpoint, after);
line('w-other', 'a303', 10);
line('w', 'a303', 0, { id: 'w-a303-damaged', damaged: true });
line('w-other', 'a303', 0, { id: 'w-other-a303-damaged', damaged: true });
line('w', 'a303', 0, { id: 'w-a303-zero-time', timestamp: 0 });
line('w', 'a303', 0, { id: 'w-a303-far-future', timestamp: 4102444800 });

const note = (checkpoint, ...lines) => ({ checkpoint, lines });
const both = (checkpoint, after) => note(checkpoint, `log-${checkpoint}`, `w-${checkpoint}-${after}`);
const record = (checkpoint, after, fault) => ({ checkpoint, timestamp: at + after, ...(fault && { fault }) });
async function add(id, stored, notes, written, expected, { witness = ['w'], logs = ['log'], changes } = {}) {
  const item = { id: 'witness-restore-' + id, witness, logs, record: stored, notes, written, ...(changes && { changes }) };
  const { outcome } = await runCase(vector, item);
  assert.equal(expectedOf(outcome), expected, id);
  vector.cases.push({ ...item, expected, ...outcome });
}
const CURRENT = 'CURRENT', BEHIND = 'BEHIND', FORK = 'INCONSISTENT';

// The record contains the checkpoints.
await add('same-tree-and-time', record('a303', 10), [both('a303', 10)], ['a303'], CURRENT);
await add('record-is-later', record('a303', 11), [both('a303', 10)], ['a303'], CURRENT);
await add('record-is-larger', record('a305', 20), [both('a303', 10)], ['a305'], CURRENT);
await add('record-is-larger-over-a-full-tile', record('a600', 30), [both('a300', 0), both('a305', 20)], ['a600'], CURRENT);
await add('record-is-larger-at-the-same-time', record('a305', 10), [both('a303', 10)], ['a305'], CURRENT);
await add('record-and-an-empty-checkpoint', record('a303', 10), [both('empty', 0)], ['a303'], CURRENT);
await add('record-of-size-zero', record('empty', 0), [both('empty', 0)], [], CURRENT);

// The record is behind.
await add('record-is-behind', record('a300', 0), [both('a303', 10)], ['a303'], BEHIND);
await add('record-is-behind-over-a-full-tile', record('a300', 0), [both('a600', 30)], ['a600'], BEHIND);
await add('record-is-behind-at-full-tiles', record('e256', 0), [both('e512', 10)], ['e512'], BEHIND);
await add('no-record', null, [both('a303', 10)], ['a303'], BEHIND);
await add('no-record-and-an-empty-checkpoint', null, [both('empty', 0)], [], BEHIND);
await add('record-of-size-zero-is-behind', record('empty', 0), [both('a303', 10)], ['a303'], BEHIND);
await add('largest-checkpoint-is-last', record('a300', 0), [both('a303', 10), both('a305', 20)], ['a305'], BEHIND);
await add('largest-checkpoint-is-first', record('a300', 0), [both('a305', 20), both('a303', 10)], ['a305'], BEHIND);
await add('record-is-between-two-checkpoints', record('a303', 10), [both('a300', 0), both('a305', 20)], ['a305'], BEHIND);

// Only the time is behind.
await add('time-is-behind', record('a303', 10), [both('a303', 50)], ['a303'], BEHIND);
await add('later-checkpoint-is-last', record('a300', 0), [both('a303', 10), both('a303', 50)], ['a303'], BEHIND);
await add('later-checkpoint-is-first', record('a300', 0), [both('a303', 50), both('a303', 10)], ['a303'], BEHIND);
await add('time-of-a-larger-record-is-behind', record('a305', 20), [both('a303', 50)], ['a305'], BEHIND);
await add('smaller-checkpoint-is-the-latest', record('a300', 0), [both('a303', 10), both('a300', 60)], ['a303'], BEHIND);
await add('smaller-record-is-the-latest', record('a300', 70), [both('a303', 10)], ['a303'], BEHIND);
await add('time-in-the-far-future', record('a300', 0), [note('a303', 'log-a303', 'w-a303-far-future')], ['a303'], BEHIND);

// Two trees.
await add('record-of-the-same-size-and-another-root', record('x303', 10), [both('a303', 10)], ['a303'], FORK);
await add('smaller-record-of-another-tree', record('x303', 10), [both('a305', 20)], ['a305'], FORK);
await add('larger-record-of-another-tree', record('x305', 20), [both('a303', 10)], ['x305'], FORK);
await add('checkpoints-of-the-same-size-and-other-roots', record('a300', 0), [both('a305', 20), both('x305', 20)], ['a305'], FORK);
await add('checkpoints-of-two-trees', record('a300', 0), [both('a303', 10), both('x305', 20)], ['x305'], FORK);
await add('checkpoints-of-two-trees-larger-first', null, [both('x600', 30), both('a305', 20)], ['x600'], FORK);
await add('checkpoints-of-two-trees-and-a-larger-record', record('a600', 30), [both('a303', 10), both('x305', 20), both('y305', 20)], ['a600'], FORK);
await add('record-and-checkpoint-of-another-tree', record('x303', 10), [both('a303', 10), both('x305', 20)], ['x305'], FORK);
await add('empty-checkpoint-with-another-root', record('a303', 10), [both('empty-other-root', 0)], ['a303'], FORK);
await add('no-record-and-an-empty-checkpoint-with-another-root', null, [both('empty-other-root', 0), both('a303', 10)], ['a303'], FORK);
await add('fork-is-found-without-tiles', record('a300', 0), [both('a305', 20), both('x305', 20)], [], FORK);

// Two roots of one smaller size. No tile is needed.
for (const [id, written] of [['', ['a600']], ['-without-tiles', []]]) {
  await add('two-smaller-checkpoints-under-a-larger-checkpoint' + id, record('a300', 0), [both('x305', 20), both('a305', 20), both('a600', 30)], written, FORK);
  await add('checkpoint-and-record-under-a-larger-checkpoint' + id, record('x303', 10), [both('a303', 10), both('a600', 30)], written, FORK);
}
await add('two-smaller-checkpoints-under-a-larger-record-without-tiles', record('a600', 30), [both('a303', 10), both('x305', 20), both('y305', 20)], [], FORK);
await add('only-an-empty-checkpoint-with-another-root', null, [both('empty-other-root', 0)], [], FORK);

// The keys of the witness.
const change = { witness: ['w', 'w-old'] };
await add('line-of-the-old-key', record('a300', 0), [note('a303', 'log-a303', 'w-old-a303-10')], ['a303'], BEHIND, change);
await add('lines-of-both-keys', record('a300', 0), [note('a303', 'log-a303', 'w-a303-10', 'w-old-a303-10')], ['a303'], BEHIND, change);
await add('lines-of-both-keys-with-two-times', record('a300', 0), [note('a305', 'log-a305', 'w-old-a305-25', 'w-a305-20')], ['a305'], BEHIND, change);
await add('old-key-signed-another-tree', record('a300', 0), [both('a305', 20), note('x305', 'log-x305', 'w-old-x305-20')], ['a305'], FORK, change);
await add('line-of-the-new-key-is-damaged', record('a300', 0), [note('a303', 'log-a303', 'w-a303-damaged', 'w-old-a303-10')], ['a303'], BEHIND, change);
await add('old-mldsa44-key', null, [note('none', 'ed25519-none', 'witness-old')], [], BEHIND, { witness: ['witness-new', 'witness-old'], logs: ['log-old'] });
await add('old-key-is-not-in-the-settings', record('a300', 0), [note('a303', 'log-a303', 'w-old-a303-10')], ['a303'], 'WITNESS_RESTORE_NOTE_MONITOR_WITNESS_SIGNATURE');

// Lines that do not decide. They can be left out of the monitor checkpoint.
await add('log-line-is-damaged', record('a300', 0), [note('a303', 'log-a303-damaged', 'w-a303-10')], ['a303'], BEHIND);
await add('no-log-line', record('a300', 0), [note('a303', 'w-a303-10')], ['a303'], BEHIND);
await add('later-checkpoint-has-no-log-line', record('a300', 0), [note('a303', 'w-a303-50'), both('a303', 10)], ['a303'], BEHIND);
await add('largest-checkpoint-has-no-log-line', record('a300', 0), [both('a303', 10), note('a305', 'w-a305-20')], ['a305'], BEHIND);
await add('log-key-is-not-listed', record('a300', 0), [both('a303', 10)], ['a303'], BEHIND, { logs: ['log-new'] });
await add('two-log-keys', record('a300', 0), [note('a303', 'log-new-a303', 'log-a303', 'w-a303-10')], ['a303'], BEHIND, { logs: ['log', 'log-new'] });
await add('one-of-two-log-lines-is-damaged', record('a300', 0), [note('a303', 'log-a303-damaged', 'log-new-a303', 'w-a303-10')], ['a303'], BEHIND, { logs: ['log', 'log-new'] });
await add('line-of-another-witness', record('a300', 0), [note('a303', 'log-a303', 'w-other-a303-10', 'w-a303-10')], ['a303'], BEHIND);
await add('line-of-another-witness-is-damaged', record('a300', 0), [note('a303', 'log-a303', 'w-other-a303-damaged', 'w-a303-10')], ['a303'], BEHIND);
for (const [id, checkpoint, line, key] of [['ed25519', 'none', 'ed25519-none', 'log-ed'], ['mldsa44', 'none', 'mldsa44-valid', 'log-44'],
  ['ed25519-with-an-extension-line', 'one', 'ed25519-one', 'log-ed'], ['mldsa44-with-an-extension-line', 'one', 'mldsa44-valid', 'log-44']])
  await add('log-line-' + id, null, [note(checkpoint, line, 'w-none-10')], [], BEHIND, { logs: [key] });

// Tiles that are missing or wrong.
const part = 'tile/0/001.p/47';
for (const [id, fault, expected] of [['missing', 'missing', 'TLOG_TILES_MISSING'], ['damaged', 'flip', 'TLOG_TILES_ROOT'], ['short', 'cut', 'TLOG_TILES_LENGTH'], ['not-read', 'throw', 'WITNESS_RESTORE_READ']])
  await add('tile-is-' + id, record('a300', 0), [both('a303', 10)], ['a303'], expected, { changes: { [part]: fault } });
await add('tiles-of-another-tree', record('a300', 0), [both('a303', 10)], ['x303'], 'TLOG_TILES_ROOT');

// Notes that are no statement of this witness, and records of the wrong form.
const fault = (id, notes, expected, options) => add(id, record('a300', 0), notes, ['a303'], expected, options);
const noLine = 'WITNESS_RESTORE_NOTE_MONITOR_WITNESS_SIGNATURE';
await fault('no-line-of-the-witness', [note('a303', 'log-a303')], noLine);
await fault('line-of-another-witness-only', [note('a303', 'log-a303', 'w-other-a303-10')], noLine);
await fault('line-of-the-witness-is-damaged', [note('a303', 'log-a303', 'w-a303-damaged')], noLine);
await fault('line-of-the-witness-is-for-another-tree', [note('a303', 'log-a303', 'w-x303-10')], noLine);
await fault('line-of-the-witness-has-the-time-zero', [note('a303', 'log-a303', 'w-a303-zero-time')], noLine);
await fault('second-checkpoint-has-a-fault', [both('a300', 0), note('a303', 'log-a303', 'w-a303-damaged')], noLine);
await fault('checkpoint-of-the-wrong-form', [both('a303', 10), { text: 'not a checkpoint\n' }], 'WITNESS_RESTORE_NOTE_CHECKPOINT_ENCODING');
await fault('checkpoint-of-another-log', [both('a303', 10), note('other-log', 'log-other-other-log', 'w-other-log-10')], 'WITNESS_RESTORE_ORIGIN');
await fault('log-is-not-known', [both('a303', 10)], 'WITNESS_RESTORE_ORIGIN', { logs: null });
for (const wrong of ['other-origin', 'short-root', 'number-size', 'zero-time', 'zero-size-other-root', 'no-value'])
  await add('record-with-' + wrong, record('a300', 0, wrong), [both('a303', 10)], ['a303'], 'WITNESS_RESTORE_RECORD');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-restore.json', import.meta.url), text);
console.log('witness-restore vectors', vector.cases.length, sha(text), text.length);
