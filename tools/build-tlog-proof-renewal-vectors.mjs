// Freeze renewals of tlog-proof files. The ML-DSA-44 and Ed25519 lines are those of
// vectors/tlog-policy.json. All new signatures are ML-DSA-87, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { buildTree, sha, storedCheckpoints } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { renewCase } from '../reference/tlog-proof-renewal-fixtures.mjs';

const at = 1700000100, origin = 'log.example/renewal', classical = storedCheckpoints.one.origin;
const sources = ['vectors/tlog-policy.json', 'vectors/key-rotation.json'];
const vector = {
  schemaVersion: 1,
  scope: 'Moving a tlog-proof file to a later checkpoint of the same log under a new policy',
  source: { proof: 'c2spProof', checkpoint: 'c2spCheckpoint', tiles: 'c2spTiles', policy: 'c2spPolicy', cosignature: 'c2spCosignature', signedNote: 'c2spNote' },
  sourceVectors: Object.fromEntries(sources.map(path => [path, sha(readFileSync(new URL(`../${path}`, import.meta.url)))])),
  at, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-renewal-', checkpoints: {}, keys: {}, lines: {}, cases: [],
};
const tree = (id, size, { kind = 'records', changed, name = origin } = {}) => {
  const item = { kind, size: String(size), ...(changed && { changed }) };
  vector.checkpoints[id] = { origin: name, size: item.size, rootHex: buildTree(vector.recordPrefixAscii, item).root.toString('hex'), tree: item };
};
// `n` trees continue each other. A `b` tree has another entry 1, and a `c` tree another entry 299.
for (const size of [1, 2, 3, 5, 255, 256, 257, 300, 512, 65535, 65536, 65537, 70000]) tree(`n${size}`, size);
for (const size of [3, 5, 300, 70000]) tree(`b${size}`, size, { changed: { 1: 'other-1' } });
tree('c70000', 70000, { changed: { 299: 'other-299' } });
// Trees whose entries are all equal, with the longest proofs.
tree('e63', 2n ** 63n + 1n, { kind: 'equal' });
tree('e64', 2n ** 64n - 1n, { kind: 'equal' });
// The log of the stored lines grows, or has another first entry.
tree('k2', 2, { name: classical, changed: { 0: 'extension-leaf' } });
tree('k300', 300, { name: classical, changed: { 0: 'extension-leaf' } });
tree('f300', 300, { name: classical });
vector.checkpoints.k1 = { ...storedCheckpoints.one, size: '1', tree: { kind: 'records', size: '1', changed: { 0: 'extension-leaf' } } };
// The same tree under another name.
vector.checkpoints.elsewhere = { ...vector.checkpoints.n5, origin: 'log.example/elsewhere' };

const pairs = {};
for (const [id, role, name] of [['old', 'log', origin], ['new', 'log', origin], ['new-k', 'log', classical], ['log2', 'log', 'log.example/elsewhere'],
  ['w1', 'witness', 'witness.example/w1'], ['w2', 'witness', 'witness.example/w2']]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
function line(key, checkpoint, { timestamp = at, suffix = '' } = {}) {
  const { name, role } = vector.keys[key], target = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8), id = `${key}-${checkpoint}${suffix}`;
  if (vector.lines[id]) return id;
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (suffix === '-damaged') signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint, timestamp, ...(suffix === '-damaged' && { damaged: true }), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
  return id;
}
const side = (checkpoint, ...keys) => ({ checkpoint, lines: keys.map(key => key.startsWith('=') ? key.slice(1) : line(key, checkpoint)) });
const before = (checkpoint, index, ...keys) => ({ index: String(index), ...side(checkpoint, ...(keys.length ? keys : ['old'])) });
const after = (checkpoint, ...keys) => side(checkpoint, ...(keys.length ? keys : ['new']));
const oldOnly = ['log <old>', 'quorum none'], newOnly = ['log <new>', 'quorum none'];
const RENEWED = 'RENEWED', FORK = 'TLOG_PROOF_RENEWAL_FORK', ORIGIN = 'TLOG_PROOF_RENEWAL_ORIGIN', SIZE = 'TLOG_PROOF_RENEWAL_SIZE';
async function add(id, old, next, expected, extra = {}) {
  const item = { id: 'tlog-proof-renewal-' + id, policy: oldOnly, newPolicy: newOnly, old, next, ...extra };
  const { outcome } = await renewCase(vector, item);
  assert.equal([outcome.expected, outcome.part, outcome.path].filter(Boolean).join(' '), expected, `${id} ${JSON.stringify(outcome).slice(0, 600)}`);
  vector.cases.push({ ...item, ...outcome });
}

// From a stored classical line to ML-DSA-87.
const k = { newPolicy: ['log <new-k>', 'quorum none'] };
for (const [name, stored, policy] of [['mldsa44', '=mldsa44-valid', ['log <log-44>', 'quorum none']], ['ed25519', '=ed25519-none', ['log <log-ed>', 'quorum none']]]) {
  const old = before('one', 0, stored);
  await add(`${name}-same-tree`, old, after('k1', 'new-k'), RENEWED, { ...k, policy });
  await add(`${name}-next-size`, old, after('k2', 'new-k'), RENEWED, { ...k, policy });
  await add(`${name}-larger`, old, after('k300', 'new-k'), RENEWED, { ...k, policy });
  await add(`${name}-another-first-entry`, old, after('f300', 'new-k'), FORK, { ...k, policy });
  await add(`${name}-old-policy-has-only-the-new-key`, old, after('k300', 'new-k'), 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED previous', { ...k, policy: k.newPolicy });
}
// The new policy decides what the new file relies on.
await add('new-policy-needs-only-an-mldsa44-line', before('one', 0, '=ed25519-none'), side('one', '=mldsa44-valid'), RENEWED, { policy: ['log <log-ed>', 'quorum none'], newPolicy: ['log <log-44>', 'quorum none'] });
// A policy with both log keys accepts a checkpoint whose only log line is of the old one.
await add('both-log-keys-and-only-the-old-mldsa44-line', before('one', 0, '=mldsa44-valid'), side('one', '=mldsa44-valid'), RENEWED, { policy: ['log <log-44>', 'quorum none'], newPolicy: ['log <log-44>', 'log <new-k>', 'quorum none'] });
await add('both-log-keys-and-only-the-old-line', before('n3', 1), after('n5', 'old'), RENEWED, { newPolicy: ['log <old>', 'log <new>', 'quorum none'] });

// Sizes and indexes.
for (const [from, to, index] of [[1, 1, 0], [1, 2, 0], [2, 3, 0], [2, 3, 1], [3, 5, 2], [5, 5, 3], [255, 256, 254], [256, 256, 255], [256, 257, 0], [256, 257, 255],
  [257, 512, 256], [300, 70000, 0], [300, 70000, 255], [300, 70000, 256], [300, 70000, 299], [65535, 65536, 65534], [65536, 65537, 65535], [65537, 70000, 65536], [70000, 70000, 69999]])
  await add(`${from}-to-${to}-entry-${index}`, before(`n${from}`, index), after(`n${to}`), RENEWED);
await add('largest-sizes-first-entry', before('e63', 0), after('e64'), RENEWED);
await add('largest-sizes-last-entry', before('e63', 2n ** 63n), after('e64'), RENEWED);
await add('one-buffer-for-all-tiles', before('n300', 299), after('n70000'), RENEWED, { oneBuffer: true });

// What is carried over, and what the result describes.
await add('extra-data', { ...before('n3', 1), extraHex: '00ff0a' }, after('n5'), RENEWED);
await add('extra-data-of-zero-bytes', { ...before('n3', 1), extraHex: '' }, after('n5'), RENEWED);
await add('old-file-with-both-lines', before('n3', 1, 'old', 'new'), after('n5'), RENEWED);
await add('new-checkpoint-with-both-lines', before('n3', 1), after('n5', 'old', 'new'), RENEWED);
const witnessed = ['log <new>', 'witness w1 <w1>', 'witness w2 <w2>', 'quorum w1'], seen = ['log <old>', 'witness w1 <w1>', 'quorum w1'];
const early = (key, checkpoint) => '=' + line(key, checkpoint, { timestamp: at - 1000, suffix: '-early' });
await add('witness-times-of-both-files', before('n3', 1, 'old', early('w1', 'n3')), after('n5', 'new', 'w1'), RENEWED, { policy: seen, newPolicy: witnessed });
await add('maximum-age-is-for-the-new-checkpoint', before('n3', 1, 'old', early('w1', 'n3')), after('n5', 'new', 'w1'), RENEWED, { policy: seen, newPolicy: witnessed, maxAge: 999 });
await add('new-witness-line-at-the-maximum-age', before('n3', 1), after('n5', 'new', early('w1', 'n5')), RENEWED, { newPolicy: witnessed, maxAge: 1000 });

// The old file does not pass.
const REQUIRED = 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED', QUORUM = 'TLOG_POLICY_QUORUM_NOT_MET', damaged = (key, checkpoint) => '=' + line(key, checkpoint, { suffix: '-damaged' });
await add('old-line-is-damaged', before('n3', 1, damaged('old', 'n3')), after('n5'), 'TLOG_POLICY_LOG_SIGNATURE previous');
await add('old-file-without-its-quorum', before('n3', 1), after('n5'), `${QUORUM} previous`, { policy: seen });
await add('old-proof-is-damaged', { ...before('n3', 1), damaged: true }, after('n5'), 'TLOG_PROOF_INCLUSION previous');
await add('another-leaf', before('n3', 1), after('n5'), 'TLOG_PROOF_INCLUSION previous', { leafEntry: 'other-1' });

// The new checkpoint does not pass.
await add('new-line-is-damaged', before('n3', 1), after('n5', damaged('new', 'n5')), 'TLOG_POLICY_LOG_SIGNATURE renewed');
await add('new-checkpoint-with-only-the-old-line', before('n3', 1), after('n5', 'old'), `${REQUIRED} renewed`);
await add('new-checkpoint-without-its-quorum', before('n3', 1), after('n5'), `${QUORUM} renewed`, { newPolicy: witnessed });
await add('new-checkpoint-with-another-witness', before('n3', 1), after('n5', 'new', 'w2'), `${QUORUM} renewed`, { newPolicy: witnessed });
await add('new-witness-line-above-the-maximum-age', before('n3', 1), after('n5', 'new', early('w1', 'n5')), `${QUORUM} renewed`, { newPolicy: witnessed, maxAge: 999 });

// Not a fork: no tile is read and there is no evidence.
await add('one-entry-less', before('n3', 1), after('n2'), SIZE);
await add('smaller-and-another-tree', before('n5', 1), after('b3'), SIZE);
await add('another-log-with-the-same-tree', before('n5', 1), after('elsewhere', 'log2'), ORIGIN, { newPolicy: ['log <log2>', 'quorum none'] });
await add('another-log-with-a-smaller-tree', before('n256', 0), after('elsewhere', 'log2'), ORIGIN, { newPolicy: ['log <log2>', 'quorum none'] });
await add('another-log-with-a-larger-tree', before('n3', 1), after('elsewhere', 'log2'), ORIGIN, { newPolicy: ['log <log2>', 'quorum none'] });

// Forks. The changed entry is the one of the file, another one, or one after the old tree.
await add('fork-in-the-entry', before('n3', 1), after('b5'), FORK);
await add('fork-in-another-entry', before('n3', 2), after('b5'), FORK);
await add('fork-with-the-same-size', before('n5', 1), after('b5'), FORK);
await add('fork-with-the-same-size-in-another-entry', before('n5', 4), after('b5'), FORK);
await add('fork-with-both-lines', before('n3', 1), after('b5', 'old', 'new'), FORK);
await add('fork-with-three-levels', before('n300', 1), after('b70000'), FORK);
await add('fork-in-the-last-entry-of-the-old-tree', before('n300', 0), after('c70000'), FORK);
await add('change-after-the-old-tree', before('n256', 0), after('c70000'), RENEWED);
await add('fork-with-one-buffer-for-all-tiles', before('n300', 1), after('b70000'), FORK, { oneBuffer: true });

// Tiles with a fault. A fault is never a fork. 'tile/0/001' is for the old tree and 'tile/0/000' for the entry only.
const LENGTH = 'TLOG_TILES_LENGTH', ROOT = 'TLOG_TILES_ROOT', TILE = 'TLOG_PROOF_RENEWAL_TILE', small = 'tile/0/000.p/5';
for (const [fault, code] of [['fails', TILE], ['absent', LENGTH], ['cut', LENGTH], ['flip', ROOT]]) {
  await add(`tile-${fault}`, before('n3', 1), after('n5'), fault === 'flip' ? code : `${code} ${small}`, { tile: { [fault]: small } });
  await add(`tile-${fault}-for-the-old-tree`, before('n300', 0), after('n70000'), `${code} tile/0/001`, { tile: { [fault]: 'tile/0/001' } });
  await add(`tile-${fault}-for-the-entry`, before('n300', 0), after('n70000'), `${code} tile/0/000`, { tile: { [fault]: 'tile/0/000' } });
  await add(`tile-${fault}-with-the-same-size`, before('n5', 1), after('n5'), fault === 'flip' ? code : `${code} ${small}`, { tile: { [fault]: small } });
}
await add('tiles-of-the-old-tree-in-a-fork', before('n3', 1), after('b5'), ROOT, { tile: { from: 'n5' } });
await add('tile-flip-in-a-fork', before('n300', 1), after('b70000'), `${ROOT} tile/0/001`, { tile: { flip: 'tile/0/001' } });

writeFileSync(new URL('../vectors/tlog-proof-renewal.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
console.log(vector.cases.length, 'cases');
