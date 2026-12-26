import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCase } from './number-limits-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/number-limits.json', import.meta.url)));
const recorded = new Map(vector.cases.map(({ id, expected, details }) => [id, { expected, ...details }]));

assert.equal(vector.cases.length, 147);
assert.equal(recorded.size, 147);
for (const { id, input } of vector.cases) test(id, { timeout: 60000 }, async () => assert.deepEqual(await runCase(vector, input), recorded.get(id)));

test('the two sides of each limit have different results', () => {
  for (const pair of vector.pairs) {
    assert(pair.length === 2 && pair.every(id => recorded.has(id)), pair.join());
    assert.notDeepEqual(recorded.get(pair[0]), recorded.get(pair[1]), pair.join());
  }
  const paired = new Set(vector.pairs.flat());
  assert.deepEqual([...recorded.keys()].filter(id => !paired.has(id)), vector.oneSided.map(({ id }) => id));
});
