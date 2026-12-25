// Freeze which partial files of a tiled log can be removed. Nothing here is signed.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { formatEntriesPath, formatTilePath, removablePartialFiles } from '../reference/tlog-tiles.mjs';

const vector = { schemaVersion: 1, scope: 'The partial files of a tiled log that can be removed', source: { tiles: 'c2spTiles' }, cases: [] };
function add(id, size, paths, expected) {
  const item = { id: 'tlog-removable-files-' + id, size: String(size), paths };
  if (typeof expected === 'string') {
    assert.throws(() => removablePartialFiles(size, paths), { code: expected }, id);
    vector.cases.push({ ...item, expected });
  } else {
    assert.deepEqual(removablePartialFiles(size, paths), expected, id);
    vector.cases.push({ ...item, expected: 'VALID', removable: expected });
  }
}
const tile = (level, index, width) => formatTilePath({ level, index: BigInt(index), width }), bundle = (index, width) => formatEntriesPath({ index: BigInt(index), width });
const both = (index, width) => [tile(0, index, width), bundle(index, width)];

add('empty-log', 0n, [...both(0), ...both(0, 5)], []);
add('no-paths', 300n, [], []);
add('first-tile-is-not-full', 255n, [...both(0), ...both(0, 255)], []);
add('first-tile-is-full', 256n, [...both(0), ...both(0, 255), tile(1, 0, 1)], both(0, 255));
add('several-widths', 300n, [...both(0), ...both(0, 1), ...both(0, 9), ...both(0, 255), ...both(1, 44), tile(1, 0, 1)], [...both(0, 1), ...both(0, 9), ...both(0, 255)]);
add('smaller-width-of-the-last-tile', 300n, [...both(0), ...both(1, 40), ...both(1, 44)], []);
// The state has 300 entries and clients read the checkpoint of 250.
const files = [...both(0), ...both(0, 200), ...both(0, 250), ...both(1, 44), tile(1, 0, 1)];
add('published-size', 250n, files, []);
add('state-size', 300n, files, [...both(0, 200), ...both(0, 250)]);
add('full-files-are-absent', 300n, [...both(0, 250), ...both(1, 44)], []);
add('full-tile-only', 300n, [tile(0, 0), ...both(0, 250)], [tile(0, 0, 250)]);
add('full-bundle-only', 300n, [bundle(0), ...both(0, 250)], [bundle(0, 250)]);
add('second-tile-one-below', 511n, [...both(1), ...both(1, 200)], []);
add('second-tile', 512n, [...both(1), ...both(1, 200)], both(1, 200));
add('level-1-one-below', 65535n, [tile(1, 0), tile(1, 0, 255), ...both(255), ...both(255, 255)], []);
add('level-1', 65536n, [tile(1, 0), tile(1, 0, 255), ...both(255), ...both(255, 255), tile(2, 0, 1)], [tile(1, 0, 255), ...both(255, 255)]);
add('level-2-one-below', 16777215n, [tile(2, 0), tile(2, 0, 255)], []);
add('level-2', 16777216n, [tile(2, 0), tile(2, 0, 255)], [tile(2, 0, 255)]);
add('index-with-more-elements', 1n << 32n, [...both(1234067), ...both(1234067, 8), ...both(16777216), ...both(16777216, 8)], both(1234067, 8));
add('largest-size', (1n << 64n) - 1n, [tile(7, 0), tile(7, 0, 255), tile(6, 254), tile(6, 254, 3), tile(6, 255), tile(6, 255, 3), ...both((1n << 56n) - 2n), ...both((1n << 56n) - 2n, 4), ...both((1n << 56n) - 1n), ...both((1n << 56n) - 1n, 4)],
  [tile(6, 254, 3), ...both((1n << 56n) - 2n, 4)]);
add('level-above-every-tree', (1n << 64n) - 1n, [tile(8, 0), tile(8, 0, 1), tile(63, 0), tile(63, 0, 1)], []);
add('path-given-twice', 256n, [tile(0, 0, 5), tile(0, 0), tile(0, 0, 5)], [tile(0, 0, 5)]);
add('order-of-the-paths', 256n, [bundle(0, 7), tile(0, 0), tile(0, 0, 9), bundle(0), tile(0, 0, 2)], [bundle(0, 7), tile(0, 0, 9), tile(0, 0, 2)]);
const strange = ['checkpoint', '', 'tile/0/000.p/0', 'tile/0/000.p/256', 'tile/0/000.p/05', 'tile/0/0.p/5', 'tile/0/x000/000.p/5', 'tile/00/000.p/5', 'tile/64/000.p/5', '/tile/0/000.p/5',
  'tile/0/000.p/5/', 'tile/0/000.p/5\n', 'log/tile/0/000.p/5', 'tile/0/000.p', 'tile/0/000.p/5/../9', 'tile/entries/000.p/300', 'tile/entries/0/000.p/5', 'Tile/0/000.p/5', 'tile\\0\\000.p\\5', 'issuer/000.p/5'];
add('paths-that-are-no-files-of-the-log', 300n, [...both(0), ...strange, tile(0, 0, 5)], [tile(0, 0, 5)]);
add('path-that-is-no-text', 300n, [tile(0, 0), 5], 'TLOG_TILES_INPUT');
add('paths-are-no-list', 300n, tile(0, 0, 5), 'TLOG_TILES_INPUT');
add('negative-size', -1n, [], 'TLOG_TILES_RANGE');
add('size-of-65-bits', 1n << 64n, [], 'TLOG_TILES_RANGE');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-removable-files.json', import.meta.url), text);
console.log('tlog-removable-files vectors', vector.cases.length, sha(text), text.length);
