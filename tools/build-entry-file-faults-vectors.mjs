import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { entryChange, logEntries, runEntryFileCase } from '../reference/entry-file-faults-fixtures.mjs';

const at = 1700000100, origin = 'log.example/entry-file-faults';
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const vector = {
  schemaVersion: 1,
  scope: 'Entry bundle faults during a repeated append and the subtree request byte limit',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  at, origin, recordPrefixAscii: 'certconcord-',
  key: { algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') },
  answersHavePrevious: true, checkpoints: {}, cases: [],
};

const signatures = new Map();
function signer(input) {
  const key = input.toString('hex');
  if (!signatures.has(key)) {
    const root = input.subarray(-32), size = input.readBigUInt64BE(input.length - 40);
    const timestamp = input.readBigUInt64BE(13 + Buffer.byteLength(origin));
    const signature = sign(null, input, { key: privateKey, context: Buffer.alloc(0) }), stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(timestamp);
    const id = `${size}-${root.toString('hex').slice(0, 8)}-${timestamp}`;
    assert.ok(!(id in vector.checkpoints));
    const line = Buffer.concat([mlDsa87C2spKeyID(origin, publicKey), stamp, signature]).toString('base64');
    vector.checkpoints[id] = { size: String(size), rootHex: root.toString('hex'), timestamp: String(timestamp),
      text: `${origin}\n${size}\n${root.toString('base64')}\n\n\u2014 ${origin} ${line}\n` };
    signatures.set(key, { id, signature });
  }
  return signatures.get(key);
}

const prefix = 'entry-file-faults-';
async function add(id, input, expected, details) {
  const item = { id: prefix + id, ...input };
  const outcome = await runEntryFileCase(vector, item, signer);
  assert.equal(outcome.expected, expected, id);
  if (details) assert.deepEqual(outcome, { expected, ...details }, id);
  vector.cases.push({ ...item, ...outcome });
}

const hash = 'TLOG_TILES_ENTRY_HASH_UNKNOWN';
async function repeat(id, faults, expected, { initial = 300, count = 3, other = { count: 210 }, written = true, repair = false } = {}) {
  const calls = { a: { count }, b: { count, as: 'a', repeats: 'a' }, c: other };
  if (repair) calls.d = { count, as: 'a', repeats: 'b' };
  const entries = logEntries(vector, { initial, calls }, written);
  const changes = faults.map(fault => typeof fault === 'number' ? entryChange(entries, fault)
    : Array.isArray(fault) ? entryChange(entries, ...fault) : fault);
  const steps = ['a read', 'a readFiles', `a replace ${written ? 'write-then-throw' : 'throw'}`, 'c finish',
    ...changes, 'b start', 'b finish', ...(repair ? [...changes, 'd start', 'd finish'] : [])];
  await add(id, { call: 'commitAppend', initial, calls, steps },
    ['TLOG_COMMIT_STORE_UNKNOWN', expected, `PUBLISHED_${entries.length}`, ...(repair ? [repair] : [])].join('_AND_'));
}

await repeat('full-before', [256], 'UNSIGNED_303');
await repeat('full-after', [511], 'UNSIGNED_303');
await repeat('full-both-sides', [256, 511], 'UNSIGNED_303');
await repeat('full-adjacent', [299, 303], 'UNSIGNED_303');
await repeat('own-first', [300], hash, { repair: 'UNSIGNED_303' });
await repeat('own-middle', [301], hash, { repair: 'UNSIGNED_303' });
await repeat('own-last', [302], hash, { repair: 'UNSIGNED_303' });
await repeat('two-bundles-full-fault', [299], 'UNSIGNED_514', { count: 214, other: { count: 3 } });
await repeat('two-bundles-partial-fault', [516], hash, { count: 214, other: { count: 3 }, repair: 'UNSIGNED_514' });
await repeat('ends-at-512', [299], 'PUBLISHED_512', { count: 212, other: { count: 212, as: 'a' }, written: false });
await repeat('ends-at-511', [299], hash, { count: 211, other: { count: 211, as: 'a' }, written: false, repair: 'PUBLISHED_511' });
await repeat('foreign-length', [[299, 'length']], 'TLOG_TILES_ENTRIES_UNKNOWN', { repair: 'UNSIGNED_303' });
await repeat('wrong-tile', ['change tile/1/000.p/2 0'], 'TLOG_TILES_ROOT_UNKNOWN');
// The comparison of the sizes 256 and 512 does not need the tile of these entries.
await repeat('wrong-tile-of-the-entries', ['change tile/0/001 0'], 'TLOG_TILES_ROOT_UNKNOWN', { initial: 256, count: 256, other: { count: 3 } });
await repeat('missing-bundle', ['remove tile/entries/001'], 'TLOG_TILES_MISSING_UNKNOWN');
await repeat('different-entries', [299], 'PUBLISHED_516', { other: { count: 213 }, written: false });

for (const [id, size, path] of [['public-full', 513, 'tile/entries/001'], ['public-full-for-partial', 303, 'tile/entries/001.p/47']])
  await add(id, { call: 'entriesFromTiles', from: prefix + 'full-before', size, start: 300, end: 303 },
    'TLOG_TILES_ENTRY_HASH', { path, index: '256' });

for (const [id, bytes, fill, count, tail, proof] of [['subtree-1048575', 1048575, 'x', 1048415], ['subtree-1048576', 1048576, 'x', 1048416],
  ['subtree-1048577', 1048577, 'x', 1048417], ['subtree-two-byte-characters-1048576', 1048576, '\u00e9', 524208],
  ['subtree-two-byte-characters-1048577', 1048577, '\u00e9', 524208, 'x'], ['subtree-proof-1048576', 1048576, 'x', 1048371, '', 1],
  ['subtree-proof-1048577', 1048577, 'x', 1048372, '', 1]]) {
  const valid = bytes <= 1048576;
  await add(id, { call: 'encodeSubtreeRequest', wireBytes: bytes, fill, count, ...(tail && { tail }), ...(proof && { proof }) },
    valid ? 'VALID' : 'SUBTREE_REQUEST', valid ? { bytes, parsed: true } : {});
}

assert.equal(vector.cases.length, 25);
const text = JSON.stringify(vector, null, 1) + '\n';
writeFileSync(new URL('../vectors/entry-file-faults.json', import.meta.url), text, { flag: 'wx' });
console.log('entry-file-faults vectors', vector.cases.length, Object.keys(vector.checkpoints).length, sha(text), Buffer.byteLength(text));
