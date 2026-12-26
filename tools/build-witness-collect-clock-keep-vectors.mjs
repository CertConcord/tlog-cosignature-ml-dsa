// Freeze calls of collectWitnessLines with keepLines whose clock goes back, is ahead or
// gives a negative value. All lines and keys come from earlier vectors.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { runCase, sha, sourcePaths } from '../reference/witness-collect-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const linesPath = 'vectors/witness-collect-keep-lines.json', { at, keys, lines } = JSON.parse(read(linesPath));
const vector = {
  schemaVersion: 1,
  scope: 'Collecting witness lines for a checkpoint that already has some of them, with a clock that goes back',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors: Object.fromEntries([linesPath, ...sourcePaths].map(path => [path, sha(read(path))])),
  at, maxFutureSkew: 10, cases: [],
};

const ok = (...names) => ({ status: 200, lines: names }), conflict = size => ({ status: 409, body: `${size}\n` }), late = 'w1-far-future';
const entry = (id, server = id) => `witness ${id} <${id}> <url:${server}>`;
const all = (...entries) => ['log <rotation-log>', ...entries, `group q all ${entries.map(text => text.split(' ')[1]).join(' ')}`, 'quorum q'];
const met = 'QUORUM_MET', unmet = 'QUORUM_NOT_MET', time = 'ADD_CHECKPOINT_RESPONSE_TIME', both = ['KEPT', 'ADDED'];
// The line of w2 stays and w1 is asked, if a case does not say otherwise. `clock` gives
// seconds after `at`: the reads of the call, and then `spare` ones that it does not need. A
// call that reads the clock once more then gets a value, and not only a missing one.
async function add(id, clock, spare, expected, results, item = {}) {
  const definition = { id: 'witness-collect-clock-keep-' + id, checkpoint: 'next', lines: ['log-next', 'w2'], keepLines: true, maxFutureSkew: vector.maxFutureSkew,
    policy: all(entry('w2'), entry('w1')), clock: [...clock, ...spare].map(offset => at + offset), replies: { w1: [ok('w1')] }, ...item };
  // A witness that must not be asked has no reply, and a request to it is recorded.
  for (const [, server] of definition.policy.join('\n').matchAll(/<url:(\w+)>/g)) definition.replies = { [server]: [], ...definition.replies };
  const outcome = await runCase({ ...vector, keys, lines }, definition);
  assert.deepEqual([outcome.expected, outcome.witnesses?.map(({ result }) => result)], [expected, results], id);
  if (results) assert.equal(outcome.clockReads, clock.length, id);
  vector.cases.push({ ...definition, ...outcome });
}
const lateLine = { replies: { w1: [ok(late)] } };
await add('back-to-the-limit-at-the-response', [0, -10, 0], [0, 0], met, both);
await add('back-at-the-response', [0, -11, 0], [0, 0], met, both);
await add('back-to-the-limit-at-the-end', [0, 0, -10], [-10, -10], met, both);
await add('back-at-the-end', [0, 0, -11], [-11, -11], met, both);
await add('back-after-the-start', [0, -11, -11], [-11, -11], met, both);
await add('ahead-at-the-response', [0, 120, 0], [0, 0], met, both, lateLine);
await add('ahead-at-the-response-one-less', [0, 119, 0], [0, 0], unmet, ['KEPT', time], lateLine);
await add('ahead-at-the-start', [120, 0, 0], [0, 0], met, both, lateLine);
await add('ahead-and-then-back-twice', [0, 120, 0, 0], [0, 0], met, ['KEPT', 'ADDED', 'ADDED'],
  { policy: all(entry('w2'), entry('w1'), entry('w3')), replies: { w1: [ok(late)], w3: [{ ...ok('w3'), afterClockReads: 2 }] } });
await add('negative-at-the-response', [0, -1 - at, 0], [0, 0], 'WITNESS_COLLECT_CLOCK');
await add('negative-at-the-end', [0, 0, -1 - at], [0, 0], 'WITNESS_COLLECT_CLOCK');

// The line of w1 is the second one for this address.
const shared = { policy: all(entry('w2'), entry('w3', 's'), entry('w1', 's')), replies: { s: [ok('w3', late)] } };
await add('one-response-with-two-lines', [0, 119, 120], [120, 120], unmet, ['KEPT', 'ADDED', time], shared);
await add('one-response-with-two-lines-and-back', [0, 120, 0], [0, 0], met, ['KEPT', 'ADDED', 'ADDED'], shared);

// Only a response with status 200 is a reason to read the clock.
const lost = { lines: ['log-next', 'w2', late], replies: { w1: [{ close: true }] } };
await add('lost-connection-and-a-later-line', [0, 120], [120, 120], met, ['KEPT', 'WITNESS_NETWORK'], lost);
await add('lost-connection-and-a-later-line-one-less', [0, 119], [120, 120], unmet, ['KEPT', 'WITNESS_NETWORK'], lost);
await add('no-read-for-a-409-before-a-line', [0, 119, 120], [120, 120], unmet, ['KEPT', time], { replies: { w1: [conflict(1), ok(late)] } });
await add('no-read-for-a-409-that-ends-the-requests', [0, 119], [120, 120], unmet, ['KEPT', 'WITNESS_AHEAD'], { ...lost, replies: { w1: [conflict(3)] } });

await add('new-line-for-the-one-that-stays', [0, -11, -11], [-11, -11], met, both,
  { policy: all(entry('w2', 's'), entry('w1', 's')), replies: { s: [ok('w2-second', 'w1')] } });
await add('later-line-is-replaced', [0, -11, -11], [-11, -11], met, both, { lines: ['log-next', 'w2', late] });
await add('no-line-stays', [0, -11, -11, -11], [-11, -11], met, ['ADDED', 'ADDED'],
  { lines: ['log-next'], policy: all(entry('w1'), entry('w2')), replies: { w1: [ok('w1')], w2: [{ ...ok('w2'), afterClockReads: 2 }] } });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-collect-clock-keep.json', import.meta.url), text);
console.log('witness-collect-clock-keep vectors', vector.cases.length, sha(text), text.length);
