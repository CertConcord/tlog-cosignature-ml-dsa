import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { lineOf, runCase, sha } from './witness-collect-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const stored = JSON.parse(read('vectors/witness-collect-clock-keep.json'));
const { keys, lines } = JSON.parse(read('vectors/witness-collect-keep-lines.json'));
const vector = { ...stored, keys, lines }, byID = id => vector.cases.find(item => item.id === 'witness-collect-clock-keep-' + id);
const fields = ['expected', 'requests', 'tileReads', 'clockReads', 'noteSha256', 'counted', 'witnesses'];

assert.equal(vector.cases.length, 20);
for (const item of vector.cases) test(item.id, { timeout: 30000 }, async () =>
  assert.deepEqual(await runCase(vector, item), Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]))));

test('the source vectors of the cases with kept lines and a clock that goes back are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest, path);
});

test('after a clock that fails, a new call with the same note keeps its line and gets the other one', async () => {
  const again = byID('back-after-the-start');
  for (const place of ['response', 'end']) {
    const item = byID(`negative-at-the-${place}`), outcome = await runCase(vector, item);
    // The witness has signed, but the call returns neither a note nor a record.
    assert.deepEqual(outcome, { expected: 'WITNESS_COLLECT_CLOCK', requests: again.requests, tileReads: [], clockReads: place === 'response' ? 2 : 3 });
    assert.equal(outcome.requests.w1.length, 1);
    assert.deepEqual([item.lines, item.policy], [again.lines, again.policy]);
    const next = await runCase(vector, { ...item, clock: again.clock });
    assert.deepEqual([next.expected, next.noteSha256, next.witnesses.map(({ result }) => result)], ['QUORUM_MET', again.noteSha256, ['KEPT', 'ADDED']]);
  }
});

test('a line that stays is not replaced by a newer one of its key', () => {
  const item = byID('new-line-for-the-one-that-stays');
  assert.deepEqual(item.replies.s[0].lines, ['w2-second', 'w1']);
  assert.notEqual(lineOf(vector, 'w2-second'), lineOf(vector, 'w2'));
  // The note is the same as after a response without that line.
  assert.equal(item.noteSha256, byID('back-after-the-start').noteSha256);
});
