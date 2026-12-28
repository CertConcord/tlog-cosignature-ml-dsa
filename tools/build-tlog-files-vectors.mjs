// Freeze what checkLogFiles finds in logs with damaged files. Nothing here is signed.
import { writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { buildLog, emptyRoot, entryPrefix, runCase } from '../reference/tlog-files-fixtures.mjs';

const vector = { schemaVersion: 1, scope: 'The files of a tiled log that are missing or damaged', source: { tiles: 'c2spTiles' }, entryPrefixAscii: entryPrefix, cases: [] };
async function add(id, size, faults = [], extra = {}) {
  const item = { size, ...extra, faults: faults.map(([path, change]) => ({ path, change })) };
  vector.cases.push({ id: 'tlog-files-' + id, ...item, ...await runCase(item) });
}
const nameOf = path => path.replace(/^tile\//, '').replace('.p/', '-of-width-').replaceAll('/', '-');

for (const size of [0, 1, 2, 255, 256, 257, 600, 65535, 65536, 65537, 70000]) await add(`good-${size}`, size);
await add('no-entries-and-another-root', 0, [], { rootHex: Buffer.alloc(32, 1).toString('hex') });
await add('another-root', 600, [], { rootHex: Buffer.alloc(32, 1).toString('hex') });
await add('root-of-one-entry-less', 257, [], { rootHex: buildLog(256).tree.root.toString('hex') });

// One fault in each file, and in each kind of file of a tree with three levels.
const small = [...buildLog(600).files.keys()];
for (const path of small) for (const change of ['missing', 'first-bit', 'last-bit', 'one-byte-short', 'one-byte-long']) await add(`600-${nameOf(path)}-${change}`, 600, [[path, change]]);
const large = {
  65535: ['tile/entries/007', 'tile/entries/255.p/255', 'tile/0/007', 'tile/0/255.p/255', 'tile/1/000.p/255'],
  65536: ['tile/entries/255', 'tile/0/255', 'tile/1/000', 'tile/2/000.p/1'],
  65537: ['tile/entries/007', 'tile/entries/256.p/1', 'tile/0/007', 'tile/0/256.p/1', 'tile/1/000', 'tile/2/000.p/1'],
};
for (const [size, paths] of Object.entries(large)) for (const path of paths) for (const change of ['missing', 'last-bit']) await add(`${size}-${nameOf(path)}-${change}`, Number(size), [[path, change]]);

// Two faults: all pairs of a small tree, and all pairs of the kinds of a tree with three levels.
const pairs = async (size, paths, ...both) => {
  for (const [i, first] of paths.entries()) for (const second of paths.slice(i + 1))
    for (const [a, b] of both) await add(`${size}-${nameOf(first)}-${a}-and-${nameOf(second)}-${b}`, size, [[first, a], [second, b]]);
};
await pairs(600, small, ['last-bit', 'last-bit'], ['missing', 'missing']);
await pairs(65537, large[65537], ['last-bit', 'missing']);
await add('600-bundle-short-and-its-tile', 600, [['tile/entries/001', 'one-byte-short'], ['tile/0/001', 'last-bit']]);
await add('600-last-bundle-short-and-its-tile-long', 600, [['tile/entries/002.p/88', 'one-byte-short'], ['tile/0/002.p/88', 'one-byte-long']]);

// Lost folders.
for (const size of [600, 65537]) {
  const levels = ['tile/0/', 'tile/1/', ...size > 65535 ? ['tile/2/'] : []];
  await add(`${size}-level-0-lost`, size, [['tile/0/', 'missing']]);
  await add(`${size}-all-hashes-lost`, size, levels.map(path => [path, 'missing']));
  await add(`${size}-all-hashes-damaged`, size, levels.map(path => [path, 'last-bit']));
  await add(`${size}-all-bundles-lost`, size, [['tile/entries/', 'missing']]);
  await add(`${size}-all-files-lost`, size, [['tile/', 'missing']]);
}
// More than two faults.
await add('600-upper-tile-lost-one-tile-and-another-bundle-damaged', 600, [['tile/1/000.p/2', 'missing'], ['tile/0/000', 'last-bit'], ['tile/entries/001', 'last-bit']]);
await add('65537-upper-tiles-and-one-bundle', 65537, [['tile/2/000.p/1', 'missing'], ['tile/1/000', 'missing'], ['tile/entries/007', 'last-bit']]);
await add('65537-two-tiles-with-their-bundles', 65537, [['tile/0/007', 'last-bit'], ['tile/entries/007', 'last-bit'], ['tile/0/009', 'missing'], ['tile/entries/009', 'last-bit']]);

const { root } = buildLog(0).tree;
if (!root.equals(emptyRoot)) throw new Error('empty root');
const text = JSON.stringify(vector, null, 1) + '\n';
writeFileSync(new URL('../vectors/tlog-files.json', import.meta.url), text);
console.log('tlog-files vectors', vector.cases.length, sha(text), text.length);
