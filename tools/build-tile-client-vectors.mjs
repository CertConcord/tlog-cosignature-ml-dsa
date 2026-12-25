// Freeze reads of a tiled log whose partial files can be gone. The four signatures are by two
// new ML-DSA-87 keys that exist in memory only.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { cosignatureLine } from '../reference/add-checkpoint.mjs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from '../reference/extension.mjs';
import { runCase, sha, treeOf } from '../reference/tile-client-fixtures.mjs';
import { requiredTiles, subtreeProofFromTiles } from '../reference/tlog-tiles.mjs';

const vector = {
  schemaVersion: 1,
  scope: 'Reads of hash tiles and entry bundles from the prefix of a log that can remove partial files',
  source: 'C2SP tlog-tiles, partial tiles and log entries',
  at: 1700000300, origin: 'log.example/reader', recordPrefixAscii: 'CertConcord tile reader ', keys: {}, checkpoints: {}, lines: {}, signatures: {}, cases: [],
};
const { origin, at } = vector, pairs = { log: generateKeyPairSync('ml-dsa-87'), w: generateKeyPairSync('ml-dsa-87') };
const names = { log: origin, w: 'witness.example/reader' }, roles = { log: 'log', w: 'witness' };
const keyID = { log: mlDsa87C2spKeyID(origin, pairs.log.publicKey), w: mlDsa87KeyID(names.w, pairs.w.publicKey) };
for (const [id, { publicKey }] of Object.entries(pairs)) vector.keys[id] = { role: roles[id], name: names[id], algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
const signed = (id, context) => sign(null, subtreeInput(context), { key: pairs[id].privateKey, context: Buffer.alloc(0) });
for (const size of [200, 250]) vector.checkpoints[`a${size}`] = { size: String(size), rootHex: treeOf(vector, size).root.toString('hex') };
for (const [id, size] of [['log', 200], ['log', 250], ['w', 250]]) {
  const context = { name: names[id], origin, start: 0n, end: BigInt(size), root: treeOf(vector, size).root, timestamp: BigInt(at) };
  vector.lines[`${id}-a${size}`] = { key: id, checkpoint: `a${size}`, timestamp: String(at), text: cosignatureLine(context, signed(id, context),
    { publicKey: pairs[id].publicKey, keyID: keyID[id], signatureLength: 4627, verify: verifyCosignature }) };
}
const tree = treeOf(vector, 250), subtree = subtreeProofFromTiles({ size: 250n, root: tree.root }, 8n, 16n, new Map(requiredTiles(250n, 8n, 16n).map(({ path }) => [path, tree.read(path)])));
vector.signatures['w-a250-8-16'] = { key: 'w', checkpoint: 'a250', start: '8', end: '16',
  base64: signed('w', { name: names.w, origin, start: 8n, end: 16n, root: subtree.root, timestamp: 0n }).toString('base64') };

async function add(id, item) {
  id = 'tile-client-' + id;
  assert(!vector.cases.some(other => other.id === id), id);
  vector.cases.push({ id, ...item, ...await runCase(vector, item) });
}
const files = { tile: ['readTile', 'tile/0/000'], entries: ['readEntries', 'tile/entries/000'] };
const read = (kind, width, replies, extra = {}) => {
  const [name, full] = files[kind], path = width === 256 ? full : `${full}.p/${width}`;
  return { kind: 'read', function: name, path, ...extra, replies: Object.fromEntries(replies.map((reply, i) => [i ? full : path, reply])) };
};
const good = (kind, width = 256) => ({ file: files[kind][1] + (width === 256 ? '' : `.p/${width}`) });

// Each status for each kind of file. The log has the full file.
for (const kind of ['tile', 'entries']) {
  for (const status of [200, 404, 410, 403, 500, 302]) {
    const first = width => status === 200 ? good(kind, width) : { status, ...status === 302 && { location: `/log/${files[kind][1]}` } };
    await add(`partial-${kind}-status-${status}`, read(kind, 250, [first(250), good(kind)]));
    await add(`full-${kind}-status-${status}`, read(kind, 256, [first(256)]));
  }
  // The partial file is gone and the full one fails.
  for (const status of [404, 410, 403, 500, 302])
    await add(`partial-${kind}-gone-and-full-status-${status}`, read(kind, 250, [{ status: 404 }, { status, ...status === 302 && { location: '/log/checkpoint' } }]));
  await add(`partial-${kind}-gone-and-full-connection-closed`, read(kind, 250, [{ status: 404 }, { close: true }]));
  await add(`partial-${kind}-gone-and-abort-at-the-full-file`, read(kind, 250, [{ status: 404 }, { abort: true }]));
}
for (const status of [204, 206, 429]) await add(`partial-tile-other-status-${status}`, read('tile', 250, [{ status, ...status !== 204 && good('tile', 250) }, good('tile')]));

// Lengths are those of the decoded body.
for (const change of [-1, 1]) {
  const label = change < 0 ? 'one-octet-less' : 'one-octet-more';
  await add(`partial-tile-${label}`, read('tile', 250, [{ ...good('tile', 250), add: change }, good('tile')]));
  await add(`full-tile-${label}`, read('tile', 256, [{ ...good('tile'), add: change }]));
  await add(`partial-tile-gone-and-full-${label}`, read('tile', 250, [{ status: 404 }, { ...good('tile'), add: change }]));
}
await add('partial-tile-has-the-full-content', read('tile', 250, [good('tile'), good('tile')]));
await add('tile-of-one-hash-from-the-full-tile', read('tile', 1, [{ status: 404 }, good('tile')]));
await add('tile-of-255-hashes-from-the-full-tile', read('tile', 255, [{ status: 404 }, good('tile')]));
await add('entries-of-width-255-from-the-full-file', read('entries', 255, [{ status: 410 }, good('entries')]));
await add('tile-without-a-body', read('tile', 1, [{ length: 0 }, good('tile')]));
await add('tile-with-gzip', read('tile', 250, [{ ...good('tile', 250), gzip: true }]));
await add('entries-with-gzip', read('entries', 250, [{ ...good('entries', 250), gzip: true }]));
await add('tile-with-gzip-is-too-long-after-decoding', read('tile', 256, [{ length: 1048576, gzip: true }]));
await add('entries-at-the-limit', read('entries', 1, [{ length: 65537 }]));
await add('entries-over-the-limit', read('entries', 1, [{ length: 65538 }, good('entries')]));
await add('full-entries-at-the-limit-with-gzip', read('entries', 256, [{ length: 16777472, gzip: true }]));
await add('full-entries-over-the-limit-with-gzip', read('entries', 256, [{ length: 16777473, gzip: true }]));
await add('entries-without-a-body', read('entries', 250, [{ length: 0 }]));
await add('body-without-an-end', read('tile', 250, [{ endless: true }]));

// Responses that break, and the signal.
await add('connection-closed', read('tile', 250, [{ close: true }, good('tile')]));
await add('body-ends-early', read('tile', 250, [{ ...good('tile', 250), cut: true }, good('tile')]));
await add('gzip-is-damaged', read('tile', 250, [{ ...good('tile', 250), brokenGzip: true }, good('tile')]));
await add('abort-before-the-read', read('tile', 250, [good('tile', 250)], { abort: true }));
await add('abort-before-the-response', read('tile', 250, [{ abort: true }]));
await add('abort-in-the-body', read('tile', 250, [{ ...good('tile', 200), stall: true }]));

// Paths that send no request. A prefix can end with a slash.
for (const [id, name, path] of [['entries-path-for-readtile', 'readTile', 'tile/entries/000'], ['tile-path-for-readentries', 'readEntries', 'tile/0/000'],
  ['path-with-an-element-of-zeros', 'readTile', 'tile/0/x000/000'], ['path-with-a-slash-in-front', 'readTile', '/tile/0/000'], ['older-path-form', 'readTile', 'tile/8/0/000'],
  ['checkpoint-path', 'readTile', 'checkpoint'], ['path-with-dots', 'readTile', 'tile/0/../../checkpoint'], ['path-with-a-query', 'readEntries', 'tile/entries/000?a'],
  ['path-with-width-256', 'readTile', 'tile/0/000.p/256'], ['path-is-no-text', 'readTile', 5]]) await add(id, { kind: 'read', function: name, path, replies: {} });
await add('prefix-ends-with-a-slash', read('tile', 250, [{ status: 404 }, good('tile')], { slash: true }));
for (const [id, prefix] of [['query', 'https://log.example/a?'], ['fragment', 'https://log.example/a#b'], ['user', 'https://user@log.example/a'], ['password', 'https://:b@log.example/a'],
  ['scheme', 'ftp://log.example/a'], ['relative', '/log'], ['empty', ''], ['null', null]]) await add(`prefix-${id}`, { kind: 'settings', prefix });
await add('prefix-valid', { kind: 'settings', prefix: 'https://log.example/a' });
await add('prefix-valid-http', { kind: 'settings', prefix: 'http://log.example' });
await add('without-a-signal', { kind: 'settings', prefix: 'https://log.example/a', noSignal: true });

// Readers with a checkpoint of 250 entries, after the log removed what it can by size 300.
const chain = { kind: 'chain', written: [200, 250, 300], removedBySize: 300 };
for (const [name, extra] of [['compareCheckpoints'], ['collectWitnessLines'], ['collectSubtreeSignatures'], ['checkWitnessState'], ['compareWitnessViews'], ['entriesFromTiles', { size: 250, start: 240, end: 250 }]]) {
  const id = name.replace(/[A-Z]/g, letter => '-' + letter.toLowerCase());
  await add(id, { ...chain, function: name, ...extra });
  await add(id + '-nothing-removed', { ...chain, removedBySize: null, function: name, ...extra });
}
await add('hash-after-the-width-is-changed', { ...chain, function: 'compareCheckpoints', replace: { path: 'tile/0/000', hash: 250 } });
await add('hash-within-the-width-is-changed', { ...chain, function: 'compareCheckpoints', replace: { path: 'tile/0/000', hash: 249 } });
// The full tile is not there, and the partial one was removed all the same.
await add('removal-without-the-full-tile', { ...chain, function: 'compareCheckpoints', missing: ['tile/0/000'], alsoRemoved: ['tile/0/000.p/250'] });
await add('only-the-allowed-removal-without-the-full-tile', { ...chain, function: 'compareCheckpoints', missing: ['tile/0/000'] });
// A full tile of level 1 with another last hash. The older size does not use that hash.
const large = { kind: 'chain', function: 'inclusionProofFromTiles', written: [65000, 70000], removedBySize: 70000, index: 3 };
for (const size of [65000, 70000]) {
  await add(`level-1-of-${size}`, { ...large, size });
  await add(`level-1-of-${size}-with-another-last-hash`, { ...large, size, replace: { path: 'tile/1/000', hash: 255 } });
}

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tile-client.json', import.meta.url), text);
for (const item of vector.cases) console.log(item.id.slice(12), item.expected, item.status ?? '', item.failed ?? '', item.result ?? item.length ?? '', item.cause ? JSON.stringify(item.cause) : '', '|', (item.requests ?? []).join(', '));
console.log('tile-client vectors', vector.cases.length, sha(text), text.length);
