// Freeze checks of a restored log state after partial files were removed, by the size of the
// published checkpoint and by that of a larger state that was stored and not published. The
// trees, keys and lines are those of tlog-restore.json. Nothing is signed here.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, runCase } from '../reference/tlog-restore-fixtures.mjs';

const sourcePath = 'vectors/tlog-restore.json', sourceBytes = readFileSync(new URL(`../${sourcePath}`, import.meta.url)), source = JSON.parse(sourceBytes);
const vector = {
  schemaVersion: 1,
  scope: 'The stored state of a tiled log after a restore, with partial files that were removed before',
  source: source.source,
  sourceVectors: { [sourcePath]: sha(sourceBytes) },
  cases: [],
};
const note = checkpoint => ({ checkpoint, lines: [`log-${checkpoint}`] }), old = { tree: 'a300' };
// The published checkpoint has 303 entries. A state of 600 was stored with its files, and the
// second tile is full in it. Then the state store goes back to 300 entries.
for (const [id, state, checkpoints, size, expected, removed] of [
  ['by-the-published-size', old, ['a303'], 303, 'BEHIND', 0],
  ['by-the-state-size', old, ['a303'], 600, 'TLOG_TILES_MISSING', 6],
  ['by-the-published-size-and-no-state', null, ['a303'], 303, 'BEHIND', 0],
  ['by-the-state-size-and-no-state', null, ['a303'], 600, 'TLOG_TILES_MISSING', 6],
  // A witness has the checkpoint of 305 entries, which was not published.
  ['by-the-published-size-and-a-witness-is-ahead', old, ['a303', 'a305'], 303, 'BEHIND', 0],
  ['by-the-state-size-and-a-witness-is-ahead', old, ['a303', 'a305'], 600, 'TLOG_TILES_MISSING', 6],
  // The checkpoint of 600 entries was published before the restore.
  ['after-the-larger-checkpoint-is-published', old, ['a600'], 600, 'BEHIND', 6],
  ['by-the-state-size-and-no-restore', { tree: 'a600' }, ['a303'], 600, 'CURRENT', 6],
]) {
  const item = { id: 'tlog-restore-files-removed-' + id, policy: ['log <log>', 'quorum none'], state, notes: checkpoints.map(note), written: ['a600'], removedBySize: String(size) };
  const { outcome } = await runCase(source, item);
  assert.equal(expectedOf(outcome), expected, id);
  assert.equal(outcome.removed.length, removed, id);
  vector.cases.push({ ...item, expected, ...outcome });
}

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-restore-removed-files.json', import.meta.url), text);
console.log('tlog-restore-removed-files vectors', vector.cases.length, sha(text), text.length);
