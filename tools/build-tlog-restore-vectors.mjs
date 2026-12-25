// Freeze checks of a restored log state against signed checkpoints. The ML-DSA-44 and Ed25519
// lines are stored in tlog-policy.json. New signatures are ML-DSA-87 only, and their private
// keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { sourcePath } from '../reference/tlog-publish-fixtures.mjs';
import { expectedOf, lastState, runCase } from '../reference/tlog-restore-fixtures.mjs';

const at = 1700000100, origin = 'log.example/restore', otherOrigin = 'log.example/other';
const sourceBytes = readFileSync(new URL(`../${sourcePath}`, import.meta.url)), source = JSON.parse(sourceBytes);
const vector = {
  schemaVersion: 1,
  scope: 'The stored state of a tiled log after a restore, compared with checkpoints that the log signed',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote' },
  sourceVectors: { [sourcePath]: sha(sourceBytes) },
  recordPrefixAscii: 'certconcord-',
  trees: {
    a3: [['a', 3]], a300: [['a', 300]], a303: [['a', 300], ['b', 3]], a305: [['a', 300], ['b', 3], ['c', 2]],
    a600: [['a', 300], ['b', 3], ['c', 2], ['d', 295]], x303: [['a', 300], ['x', 3]], x305: [['a', 300], ['x', 5]],
    y305: [['a', 300], ['b', 3], ['y', 2]], x550: [['a', 300], ['x', 250]], x600: [['a', 300], ['x', 300]], e256: [['e', 256]], e512: [['e', 256], ['f', 256]],
  },
  checkpoints: {}, keys: {}, lines: {}, cases: [],
};
for (const id of Object.keys(vector.trees)) {
  const { size, root } = lastState(vector, id);
  vector.checkpoints[id] = { origin, size: Number(size), rootHex: root.toString('hex') };
}
vector.checkpoints.empty = { origin, size: 0, rootHex: sha('') };
vector.checkpoints['empty-other-root'] = { origin, size: 0, rootHex: sha('x') };
vector.checkpoints['other-log'] = { ...vector.checkpoints.a303, origin: otherOrigin };
const pairs = {};
for (const [id, role, name] of [['log', 'log', origin], ['log-new', 'log', origin], ['log-other', 'log', otherOrigin], ['w1', 'witness', 'witness.example/w1']]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
function line(key, checkpoint, { id = `${key}-${checkpoint}`, timestamp = at, damaged = false } = {}) {
  const { name, role } = vector.keys[key], tree = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: tree.origin, start: 0n, end: BigInt(tree.size), root: Buffer.from(tree.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (damaged) signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint, timestamp, ...(damaged && { damaged }), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
}
for (const id of Object.keys(vector.checkpoints)) if (id !== 'other-log') line('log', id);
line('log-other', 'other-log');
line('log-new', 'a303');
line('log-new', 'a305');
line('w1', 'a303');
line('w1', 'a305');
line('log', 'a303', { id: 'log-a303-damaged', damaged: true });
line('log', 'a303', { id: 'log-a303-far-future', timestamp: 4102444800 });
line('w1', 'a303', { id: 'w1-a303-damaged', damaged: true });

const plain = ['log <log>', 'quorum none'], witnessed = ['log <log>', 'witness w1 <w1>', 'quorum w1'], both = ['log <log>', 'log <log-new>', 'quorum none'];
const note = (checkpoint, ...lines) => ({ checkpoint, lines: lines.length ? lines : [`log-${checkpoint}`] });
const state = (tree, more = {}) => ({ tree, ...more });
async function add(id, stored, notes, written, expected, { policy = plain, ...extra } = {}) {
  const item = { id: 'tlog-restore-' + id, policy, state: stored, notes, written, ...extra };
  const { outcome } = await runCase(vector, item);
  assert.equal(expectedOf(outcome), expected, `${id} ${JSON.stringify(outcome)}`);
  vector.cases.push({ ...item, expected, ...outcome });
}
const CURRENT = 'CURRENT', BEHIND = 'BEHIND', FORK = 'INCONSISTENT';

// The state contains the checkpoints.
await add('same-tree', state('a303'), [note('a303')], ['a303'], CURRENT);
await add('state-is-larger', state('a305'), [note('a303')], ['a305'], CURRENT);
await add('state-is-larger-over-a-full-tile', state('a600'), [note('a303')], ['a600'], CURRENT);
await add('state-is-larger-than-each', state('a600'), [note('a303'), note('a300'), note('a305')], ['a600'], CURRENT);
await add('files-of-the-state-are-not-written', state('a305', { pending: true }), [note('a303')], ['a303'], CURRENT);
await add('files-of-the-state-are-missing', state('a305'), [note('a303')], ['a303'], 'TLOG_TILES_MISSING');
await add('files-of-the-state-replace-other-public-bytes', state('a305', { pending: true }), [note('a303')], ['a303', 'x305'], CURRENT);
await add('no-state-and-empty-checkpoint', null, [note('empty')], [], CURRENT);
await add('state-with-an-empty-checkpoint', state('a3'), [note('empty')], ['a3'], CURRENT);

// A checkpoint is larger than the state.
await add('state-is-behind', state('a300'), [note('a303')], ['a303'], BEHIND);
await add('state-is-behind-over-a-full-tile', state('a303'), [note('a600')], ['a600'], BEHIND);
await add('state-is-behind-within-a-partial-tile', state('a3'), [note('a300')], ['a300'], BEHIND);
await add('state-is-behind-at-a-full-bundle', state('e256'), [note('e512')], ['e512'], BEHIND);
await add('no-state', null, [note('a303')], ['a303'], BEHIND);
await add('no-state-at-a-full-bundle', null, [note('e256')], ['e256'], BEHIND);
await add('witness-checkpoint-is-larger', state('a300'), [note('a303', 'log-a303', 'w1-a303'), note('a305')], ['a305'], BEHIND, { policy: witnessed });
await add('larger-checkpoint-is-first', state('a300'), [note('a305'), note('a303')], ['a305'], BEHIND);
await add('larger-checkpoint-is-not-given', state('a300'), [note('a303')], ['a305'], BEHIND);
// The full tile of this state has the same path as one of the larger tree.
await add('files-of-the-old-state-are-not-used', state('x550', { pending: true }), [note('a600')], ['a600'], FORK);
await add('old-state-with-files', state('a303', { pending: true }), [note('a305')], ['a305'], BEHIND);

// Two trees. The second case drops the state that is not usable in the first one.
await add('unsigned-state-with-files-of-another-tree', state('x600'), [note('a303')], ['x600', 'a600'], 'TLOG_TILES_ROOT');
await add('unsigned-state-is-dropped', null, [note('a303')], ['x600', 'a600'], BEHIND);
await add('larger-state-of-another-tree', state('x305'), [note('a303')], ['a303', 'x305'], FORK);
await add('smaller-state-of-another-tree', state('x303'), [note('a305')], ['a305'], FORK);
await add('state-of-the-same-size-and-another-root', state('x303'), [note('a303')], ['a303'], FORK);
await add('checkpoints-of-the-same-size-and-other-roots', state('a300'), [note('a303'), note('x303')], ['a303', 'x303'], FORK);
await add('checkpoints-of-two-trees', state('a300'), [note('a303'), note('x305')], ['a303', 'x305'], FORK);
await add('checkpoints-of-two-trees-larger-first', state('a300'), [note('x305'), note('a303')], ['a303', 'x305'], FORK);
await add('checkpoints-of-two-trees-and-a-larger-state', state('a600'), [note('a303'), note('x303')], ['x303', 'a600'], FORK);
await add('state-and-checkpoint-of-another-tree', state('x303'), [note('a303'), note('x303'), note('a305')], ['x303', 'a305'], FORK);
await add('empty-checkpoint-with-another-root', state('a3'), [note('empty-other-root')], ['a3'], FORK);
await add('empty-checkpoint-with-another-root-and-a-larger-one', state('a3'), [note('empty-other-root'), note('a300')], ['a300'], FORK);
await add('no-state-and-empty-checkpoint-with-another-root', null, [note('empty-other-root')], [], FORK);

// Files of the size that the log continues from.
const bundle = 'tile/entries/001.p/47', tile = 'tile/0/001.p/47', top = 'tile/1/000.p/1';
const next = [state('a300'), [note('a303')], ['a303']];
for (const [name, path, codes] of [
  ['bundle', bundle, { missing: 'TLOG_TILES_MISSING', flip: 'TLOG_TILES_ENTRY_HASH', cut: 'TLOG_TILES_ENTRIES' }],
  ['tile', tile, { missing: 'TLOG_TILES_MISSING', flip: 'TLOG_TILES_ROOT', cut: 'TLOG_TILES_LENGTH' }],
  ['upper-tile', top, { missing: 'TLOG_TILES_MISSING', flip: 'TLOG_TILES_ROOT', cut: 'TLOG_TILES_LENGTH' }],
]) for (const [change, code] of Object.entries(codes)) await add(`${name}-${{ missing: 'is-missing', flip: 'has-other-bytes', cut: 'has-another-width' }[change]}`, ...next, code, { changes: { [path]: change } });
await add('files-of-another-tree', state('a300'), [note('a303')], ['a303', 'x303'], 'TLOG_TILES_ROOT');
await add('no-state-and-tile-is-missing', null, [note('a303')], ['a303'], 'TLOG_TILES_MISSING', { changes: { [tile]: 'missing' } });
await add('read-of-a-file-fails', ...next, 'TLOG_RESTORE_READ', { changes: { [tile]: 'throw' } });
await add('read-of-a-bundle-fails', ...next, 'TLOG_RESTORE_READ', { changes: { [bundle]: 'throw' } });

// What a checkpoint needs. The log key has signed the size and root in each accepted one.
const fault = (id, notes, code, policy) => add(id, state('a300'), notes, ['a303'], code, policy && { policy });
await fault('checkpoint-without-quorum', [note('a303')], BEHIND, witnessed);
await fault('checkpoint-with-a-damaged-witness-line', [note('a303', 'log-a303', 'w1-a303-damaged')], BEHIND, witnessed);
await fault('checkpoint-of-a-later-time', [note('a303', 'log-a303-far-future')], BEHIND);
await fault('checkpoint-of-a-new-log-key', [note('a300'), note('a303', 'log-new-a303')], BEHIND, both);
await fault('checkpoint-with-one-valid-log-line', [note('a303', 'log-a303-damaged', 'log-new-a303')], BEHIND, both);
await fault('checkpoint-with-a-damaged-log-line', [note('a303', 'log-a303-damaged')], 'TLOG_RESTORE_NOTE_CHECKPOINT_FOLLOW_LOG_SIGNATURE');
await fault('second-checkpoint-has-a-fault', [note('a300'), note('a303', 'log-a303-damaged')], 'TLOG_RESTORE_NOTE_CHECKPOINT_FOLLOW_LOG_SIGNATURE');
await fault('checkpoint-of-an-unlisted-log-key', [note('a303', 'log-new-a303')], 'TLOG_RESTORE_NOTE_CHECKPOINT_FOLLOW_LOG_SIGNATURE');
await fault('checkpoint-without-a-log-line', [note('a303', 'w1-a303')], 'TLOG_RESTORE_NOTE_CHECKPOINT_FOLLOW_LOG_SIGNATURE', witnessed);
await fault('checkpoint-of-an-unlisted-log', [note('a303'), note('other-log', 'log-other-other-log')], 'TLOG_RESTORE_NOTE_CHECKPOINT_FOLLOW_LOG_SIGNATURE');
await fault('checkpoint-of-another-listed-log', [note('a303'), note('other-log', 'log-other-other-log')], 'TLOG_RESTORE_ORIGIN', ['log <log>', 'log <log-other>', 'quorum none']);
await fault('checkpoint-of-the-wrong-form', [note('a303'), { text: 'not a checkpoint\n' }], 'TLOG_RESTORE_NOTE_CHECKPOINT_ENCODING');
const [, size, root] = source.bodies.none.split('\n'), old = { size, rootHex: Buffer.from(root, 'base64').toString('hex') };
for (const [id, checkpoint, key, text] of [['mldsa44', 'none', 'log-44', 'mldsa44-valid'], ['ed25519', 'none', 'log-ed', 'ed25519-none'], ['ed25519-with-an-extension-line', 'one', 'log-ed', 'ed25519-one']])
  await add('log-line-' + id, old, [note(checkpoint, text)], [], CURRENT, { policy: [`log <${key}>`, 'quorum none'] });
for (const [id, text] of [['zero-time', 'mldsa44-timestamp-zero'], ['other-bytes', 'mldsa44-bit-flip']])
  await add('mldsa44-log-line-' + id, old, [note('none', text)], [], 'TLOG_RESTORE_NOTE_CHECKPOINT_FOLLOW_LOG_SIGNATURE', { policy: ['log <log-44>', 'quorum none'] });

// States of the wrong form.
for (const wrong of ['short-root', 'number-size', 'no-files', 'no-value']) await add('state-' + wrong, state('a300', { fault: wrong }), [note('a303')], ['a303'], 'TLOG_RESTORE_STATE');
await add('state-of-size-zero-with-another-root', { size: '0', rootHex: sha('x') }, [note('a303')], ['a303'], 'TLOG_RESTORE_STATE');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-restore.json', import.meta.url), text);
console.log('tlog-restore vectors', vector.cases.length, sha(text), text.length);
