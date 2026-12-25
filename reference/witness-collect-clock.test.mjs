import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCollect } from './subtree-collect-fixtures.mjs';
import { runCase } from './witness-collect-fixtures.mjs';
import { runViews } from './witness-views-fixtures.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = read('witness-collect-clock'), byID = id => vector.cases.find(item => item.id === 'witness-collect-clock-' + id);
const fields = ['expected', 'requests', 'tileReads', 'clockReads', 'noteSha256', 'counted', 'witnesses'];
const recorded = item => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.equal(vector.cases.length, 46);
for (const item of vector.cases) test(item.id, { timeout: 30000 }, async () => assert.deepEqual(await runCase(vector, item), recorded(item)));

test('a time that one call read is not used by the next call', async () => {
  for (const id of ['without-a-fast-reading', 'a-fast-first-reading', 'without-a-fast-reading']) assert.deepEqual(await runCase(vector, byID(id)), recorded(byID(id)));
});

test('a clock that fails gives no result and no lines', () => {
  for (const kind of ['error', 'negative', 'fraction', 'text', 'no-value', 'too-large']) {
    const [start, response, end] = ['at-the-start', 'at-a-response', 'at-the-end'].map(place => byID(`${kind}-${place}`));
    for (const item of [start, response, end]) assert.deepEqual([item.expected, item.witnesses], [kind === 'error' ? 'CASE_CLOCK' : 'WITNESS_COLLECT_CLOCK', undefined]);
    assert.deepEqual([start, response, end].map(({ requests, clockReads }) => [requests.w1.length, requests.w2.length, clockReads]), [[0, 0, 1], [1, 1, 3], [1, 1, 4]]);
  }
});

// The next two functions use each value of the clock as it is.
const early = 1000;
test('a clock that goes back loses no signature of collectSubtreeSignatures', async () => {
  const subtree = read('subtree-collect'), item = subtree.cases.find(({ id }) => id === 'subtree-collect-three-witnesses');
  for (let back = 1; back <= 3; back++) {
    const { value } = await runCollect(subtree, item, { clock: read => read === back ? early : subtree.at });
    // The clock is read before each request, in the order of the policy. The line of the log
    // was checked at the start, and only the request of that read is not sent.
    const results = value.witnesses.map(({ result }) => result);
    assert.deepEqual(results, Array.from({ length: 3 }, (_, i) => i + 1 === back ? 'CHECKPOINT_FUTURE' : 'SIGNED'));
    assert.equal(value.signatures.length, 2);
  }
});

test('a clock that goes back loses no view of compareWitnessViews', async () => {
  const views = read('witness-views');
  const run = (id, clock) => runViews(views, views.cases.find(item => item.id === 'witness-views-' + id), { clock });
  // Both views take part whatever the time is, so the fork is found.
  for (const back of [[1], [2], [1, 2]]) {
    const { value } = await run('views-fork-from-each-other', read => back.includes(read) ? early : views.at);
    assert.deepEqual([value.result, value.evidence.length, value.witnesses.filter(({ size }) => size !== undefined).length], ['INCONSISTENT', 1, 2]);
    assert.equal(value.witnesses.filter(({ result }) => result === 'VALID').length, 2 - back.length);
  }
  // The last read is for the policy result of the newest checkpoint.
  const steady = await run('newer-views', () => views.at), { value } = await run('newer-views', read => read === 3 ? early : views.at);
  assert.deepEqual([value.result, value.newest.note, value.witnesses], ['CONSISTENT', steady.value.newest.note, steady.value.witnesses]);
  assert.deepEqual([steady.value.newest.policy, value.newest.policy], ['MET', 'TLOG_POLICY_LOG_SIGNATURE']);
});
