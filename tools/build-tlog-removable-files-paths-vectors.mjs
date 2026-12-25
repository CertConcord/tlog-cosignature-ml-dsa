// Freeze lists in which only a path of another form names the full file. Nothing here is signed.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { removablePartialFiles } from '../reference/tlog-tiles.mjs';

const vector = { schemaVersion: 1, scope: 'Partial files whose full file is listed only under a path of another form', source: { tiles: 'c2spTiles' }, cases: [] };
for (const [id, paths] of [
  ['full-tile-with-an-element-of-zeros', ['tile/0/000.p/5', 'tile/0/x000/000']],
  ['full-tile-with-a-slash-in-front', ['tile/0/000.p/5', '/tile/0/000']],
  ['older-form-with-the-tile-height', ['tile/8/0/000.p/5', 'tile/8/0/000']],
]) {
  assert.deepEqual(removablePartialFiles(65536n, paths), [], id);
  vector.cases.push({ id: 'tlog-removable-files-paths-' + id, size: '65536', paths, expected: 'VALID', removable: [] });
}
const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-removable-files-paths.json', import.meta.url), text);
console.log('tlog-removable-files-paths vectors', vector.cases.length, sha(text), text.length);
