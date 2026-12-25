// Freeze two checks of a restored log state against checkpoints that contradict each other: with
// a state that contradicts one of them, and again without the state. The trees, keys and lines
// are those of tlog-restore.json. Nothing is signed here.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, runCase } from '../reference/tlog-restore-fixtures.mjs';

const sourcePath = 'vectors/tlog-restore.json', sourceBytes = readFileSync(new URL(`../${sourcePath}`, import.meta.url)), source = JSON.parse(sourceBytes);
const vector = {
  schemaVersion: 1,
  scope: 'The stored state of a tiled log after a restore, compared again without the state to find a fork of the checkpoints',
  source: source.source,
  sourceVectors: { [sourcePath]: sha(sourceBytes) },
  cases: [],
};
const notes = ['x303', 'a305'].map(checkpoint => ({ checkpoint, lines: [`log-${checkpoint}`] }));
// The conflict of the state leaves out that of the two checkpoints. The second call gives it.
for (const [id, state, evidence, reads] of [
  ['state-of-a-smaller-checkpoint-and-a-fork-of-the-checkpoints', { tree: 'a303' }, [[null, null]], 0],
  ['fork-of-the-checkpoints-without-the-state', null, [[0, [0, 1]]], 2],
]) {
  const item = { id: 'tlog-restore-' + id, policy: ['log <log>', 'quorum none'], state, notes, written: ['a305'] };
  const { outcome } = await runCase(source, item);
  assert.equal(expectedOf(outcome), 'INCONSISTENT', id);
  assert.deepEqual(outcome.conflicts.map(({ note, evidence: found }) => [note, found && found.notes]), evidence, id);
  assert.equal(outcome.reads.length, reads, id);
  vector.cases.push({ ...item, expected: 'INCONSISTENT', ...outcome });
}

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-restore-null-state.json', import.meta.url), text);
console.log('tlog-restore-null-state vectors', vector.cases.length, sha(text), text.length);
