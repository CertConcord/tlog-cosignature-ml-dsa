// Freeze publications of a larger checkpoint that is compared with the stored one. All
// signatures are ML-DSA-87, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { buildTree } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runCase } from '../reference/tlog-publish-consistency-fixtures.mjs';

const at = 1700000100, early = at - 60, origin = 'log.example/publish-consistency';
const vector = {
  schemaVersion: 1,
  scope: 'Publishing a larger checkpoint that is compared with the stored one by hash tiles',
  source: { checkpoint: 'c2spCheckpoint', tiles: 'c2spTiles', policy: 'c2spPolicy', cosignature: 'c2spCosignature', signedNote: 'c2spNote' },
  at, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-publish-consistency-', checkpoints: {}, keys: {}, lines: {}, cases: [],
};
// `n` trees continue each other. A `b` tree has another entry 1, and a `c` tree another entry 299.
const tree = (id, size, changed) => {
  const item = { kind: 'records', size: String(size), ...(changed !== undefined && { changed: { [changed]: `other-${changed}` } }) };
  vector.checkpoints[id] = { origin, size: item.size, rootHex: buildTree(vector.recordPrefixAscii, item).root.toString('hex'), tree: item };
};
for (const size of [0, 3, 5, 6, 256, 300, 70000]) tree(`n${size}`, size);
for (const size of [3, 5, 300, 70000]) tree(`b${size}`, size, 1);
tree('c70000', 70000, 299);
// One tree of size zero with the root of another tree, and one tree of another log.
vector.checkpoints.zero = { ...vector.checkpoints.n0, rootHex: vector.checkpoints.n3.rootHex, rootIsNotOfTree: true };
vector.checkpoints.elsewhere = { ...vector.checkpoints.n3, origin: 'log.example/elsewhere' };

const pairs = {};
for (const [id, role, name] of [['log', 'log', origin], ['log2', 'log', 'log.example/elsewhere'], ['w1', 'witness', 'witness.example/w1'], ['w2', 'witness', 'witness.example/w2']]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
function line(key, checkpoint, timestamp = at, suffix = '') {
  const { name, role } = vector.keys[key], target = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (suffix === '-damaged') signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[`${key}-${checkpoint}${suffix}`] = { key, checkpoint, timestamp, ...(suffix === '-damaged' && { damaged: true }),
    text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
}
for (const id of Object.keys(vector.checkpoints)) if (id !== 'elsewhere') { line('log', id); line('w1', id); }
line('log2', 'elsewhere');
line('w2', 'n3');
line('log', 'n3', at, '-damaged');
for (const id of ['n3', 'n5']) line('log', id, early, '-early');
line('w1', 'n5', at + 31, '-future');

const one = ['log <log>', 'log <log2>', 'witness w1 <w1>', 'quorum w1'], none = ['log <log>', 'witness w1 <w1>', 'quorum none'];
const side = (checkpoint, ...lines) => ({ checkpoint, lines: (lines.length ? lines : ['log', 'w1']).map(id => id.includes('-') ? id : `${id}-${checkpoint}`) });
async function add(id, stored, note, expected, extra = {}) {
  const item = { id: 'tlog-publish-consistency-' + id, policy: one, stored, note, ...extra };
  const { outcome } = await runCase(vector, item);
  assert.equal([outcome.expected, outcome.fault, outcome.path].filter(Boolean).join(' '), expected, `${id} ${JSON.stringify(outcome).slice(0, 600)}`);
  vector.cases.push({ ...item, ...outcome });
}
const FORK = 'TLOG_PUBLISH_FORK', TILE = 'TLOG_PUBLISH_TILE', MET = 'PUBLISHED_MET';

// Consistent trees.
await add('larger', side('n3'), side('n5'), MET);
await add('larger-from-a-full-tile', side('n256'), side('n300'), MET);
await add('larger-with-three-levels', side('n300'), side('n70000'), MET);
await add('larger-with-one-buffer-for-all-tiles', side('n300'), side('n70000'), MET, { buffer: 'reused' });
await add('larger-with-tiles-cleared-after-the-read', side('n300'), side('n70000'), MET, { buffer: 'cleared' });
await add('larger-without-a-quorum-on-both-sides', side('n3', 'log'), side('n5', 'log'), 'PUBLISHED_UNMET');

// Forks.
await add('fork', side('n3'), side('b5'), FORK);
await add('fork-in-a-full-tile', side('n300'), side('b70000'), FORK);
await add('fork-in-the-last-entry-of-the-stored-tree', side('n300'), side('c70000'), FORK);
await add('fork-with-one-buffer-for-all-tiles', side('n300'), side('b70000'), FORK, { buffer: 'reused' });
await add('fork-after-the-size-of-the-stored-tree', side('n256'), side('c70000'), MET);
await add('fork-with-the-quorum-none', side('n3', 'log'), side('b5', 'log'), FORK, { policy: none });
await add('fork-without-a-quorum-on-both-sides', side('n3', 'log'), side('b5', 'log'), FORK);
await add('fork-of-an-empty-tree-with-another-root', side('zero'), side('n5'), FORK);

// No tile is read.
await add('first', null, side('n5'), MET);
await add('smaller', side('n5'), side('n3'), 'KEPT_MET');
await add('smaller-of-another-tree', side('n5'), side('b3'), 'KEPT_MET');
await add('same-tree', side('n5', 'log'), side('n5'), MET);
await add('same-size-and-another-root', side('n5'), side('b5'), 'TLOG_PUBLISH_ROOT');
await add('kept-for-its-quorum', side('n3'), side('n5', 'log'), 'KEPT_MET');
await add('kept-for-its-quorum-and-a-fork', side('n3'), side('b5', 'log'), 'KEPT_MET');
await add('stored-line-is-damaged', side('n3', 'log-n3-damaged'), side('n5'), 'TLOG_PUBLISH_STORED');
await add('stored-of-another-log', side('elsewhere', 'log2'), side('n5'), 'TLOG_PUBLISH_ORIGIN');
await add('after-the-empty-tree', side('n0'), side('n5'), MET);

// Without the setting everything is written as before.
await add('fork-without-tiles', side('n3'), side('b5'), MET, { withoutTiles: true });
await add('empty-tree-with-another-root-without-tiles', side('zero'), side('n5'), MET, { withoutTiles: true });

// Another write between the read and the replace.
await add('lost-to-the-same-tree', side('n3'), side('n5'), MET, { lost: [side('n3', 'log', 'w1', 'w2')] });
await add('lost-to-another-size', side('n3'), side('n300'), MET, { lost: [side('n5')] });
await add('lost-to-a-fork-of-another-size', side('n3'), side('n300'), FORK, { lost: [side('b5')] });
await add('lost-to-a-fork-of-the-same-size', side('n3'), side('n5'), FORK, { lost: [side('b3')] });
await add('lost-to-an-empty-tree-with-the-same-root', side('n3'), side('n5'), FORK, { lost: [side('zero')] });
await add('lost-to-a-larger-tree', side('n3'), side('n5'), 'KEPT_MET', { lost: [side('n300')] });
await add('lost-after-the-first-was-compared', side('n0'), side('n5'), MET, { lost: [side('n3')] });

// Tiles with a fault. A fault is never a fork.
await add('tile-read-fails', side('n3'), side('n5'), `${TILE} tile/0/000.p/5`, { tile: { fails: 'tile/0/000.p/5' } });
await add('last-tile-read-fails', side('n300'), side('n70000'), `${TILE} tile/0/001`, { tile: { fails: 'tile/0/001' } });
await add('tile-is-absent', side('n3'), side('n5'), `${TILE} TLOG_TILES_LENGTH tile/0/000.p/5`, { tile: { absent: 'tile/0/000.p/5' } });
await add('tile-is-one-byte-short', side('n3'), side('n5'), `${TILE} TLOG_TILES_LENGTH tile/0/000.p/5`, { tile: { cut: 'tile/0/000.p/5' } });
await add('full-tile-in-the-place-of-a-partial-one', side('n3'), side('n5'), `${TILE} TLOG_TILES_LENGTH tile/0/000.p/5`, { tile: { full: 'tile/0/000.p/5', of: 'n300' } });
await add('tile-is-damaged', side('n3'), side('n5'), `${TILE} TLOG_TILES_ROOT`, { tile: { flip: 'tile/0/000.p/5' } });
await add('full-tile-is-damaged', side('n300'), side('n70000'), `${TILE} TLOG_TILES_ROOT tile/0/001`, { tile: { flip: 'tile/0/001' } });
await add('tiles-of-the-other-tree', side('n3'), side('b5'), `${TILE} TLOG_TILES_ROOT`, { tile: { from: 'n5' } });
await add('tile-is-damaged-in-a-fork', side('n300'), side('b70000'), `${TILE} TLOG_TILES_ROOT tile/0/001`, { tile: { flip: 'tile/0/001' } });

// The clock is read before the store, after it and after the tiles.
await add('witness-time-is-reached-while-tiles-are-read', side('n3', 'log'), side('n5', 'log', 'w1-n5-future'), MET, { times: [at, at, at + 1] });
await add('witness-time-is-not-reached', side('n3', 'log'), side('n5', 'log', 'w1-n5-future'), 'PUBLISHED_UNMET', { times: [at, at, at] });
await add('clock-goes-back-and-the-stored-quorum-is-kept', side('n3', 'log-n3-early', 'w1'), side('n5', 'log-n5-early', 'w1'), 'KEPT_UNMET', { times: [at, at, at - 31] });
await add('clock-goes-back-by-the-skew', side('n3', 'log-n3-early', 'w1'), side('n5', 'log-n5-early', 'w1'), MET, { times: [at, at, at - 30] });
await add('clock-goes-back-before-the-new-log-line', side('n3', 'log-n3-early', 'w1'), side('n5'), 'TLOG_POLICY_LOG_SIGNATURE', { times: [at, at, at - 31] });
await add('clock-goes-back-before-the-stored-log-line', side('n3'), side('n5', 'log-n5-early', 'w1'), 'TLOG_PUBLISH_STORED', { times: [at, at, at - 31] });
await add('clock-fails-after-the-tiles', side('n3'), side('n5'), 'TLOG_PUBLISH_CLOCK', { times: [at, at, -1] });

writeFileSync(new URL('../vectors/tlog-publish-consistency.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
console.log(vector.cases.length, 'cases');
