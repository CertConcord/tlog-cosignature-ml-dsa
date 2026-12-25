// Freeze checks of a restored log state against checkpoints with two roots of one smaller size.
// The trees, keys and lines are those of tlog-restore.json. Nothing is signed here.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { expectedOf, runCase } from '../reference/tlog-restore-fixtures.mjs';

const sourcePath = 'vectors/tlog-restore.json', sourceBytes = readFileSync(new URL(`../${sourcePath}`, import.meta.url)), source = JSON.parse(sourceBytes);
const vector = {
  schemaVersion: 1,
  scope: 'The stored state of a tiled log after a restore, with two roots of one size below the largest tree',
  source: source.source,
  sourceVectors: { [sourcePath]: sha(sourceBytes) },
  cases: [],
};
const note = checkpoint => ({ checkpoint, lines: [`log-${checkpoint}`] });
async function add(id, tree, notes, written) {
  const item = { id: 'tlog-restore-' + id, policy: ['log <log>', 'quorum none'], state: { tree }, notes: notes.map(note), written };
  const { outcome } = await runCase(source, item);
  assert.equal(expectedOf(outcome), 'INCONSISTENT', id);
  assert.deepEqual(outcome.reads, [], id);
  vector.cases.push({ ...item, expected: 'INCONSISTENT', ...outcome });
}
for (const [id, written] of [['', ['a600']], ['-without-files', []]]) {
  await add('two-smaller-checkpoints-under-a-larger-checkpoint' + id, 'a300', ['x305', 'a305', 'a600'], written);
  await add('checkpoint-and-state-under-a-larger-checkpoint' + id, 'x303', ['a303', 'a600'], written);
}
await add('two-smaller-checkpoints-under-a-larger-state-without-files', 'a600', ['a303', 'x305', 'y305'], []);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-restore-same-size.json', import.meta.url), text);
console.log('tlog-restore-same-size vectors', vector.cases.length, sha(text), text.length);
