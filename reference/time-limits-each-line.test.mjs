import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCase } from './time-limits-each-line-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/time-limits-each-line.json', import.meta.url)));
const settings = ['id', 'base', 'at', 'maxFutureSkew', 'maxAge'];
const recorded = item => Object.fromEntries(Object.entries(item).filter(([name]) => !settings.includes(name)));

assert.equal(vector.cases.length, 128);
for (const item of vector.cases) test(item.id, { timeout: 60000 }, async () => assert.deepEqual(await runCase(vector, item), recorded(item)));

test('the two cases of each line have different results', () => {
  const pairs = Map.groupBy(vector.cases, ({ id }) => id.replace(/-(29|86399|31|86401)-(after|at)$/, '').replace(/-(edge-sum-2-at|beyond-sum-4-after)$/, '-sum'));
  assert.equal(pairs.size, 64);
  for (const [name, items] of pairs) {
    assert.equal(items.length, 2, name);
    assert.notDeepEqual(recorded(items[0]), recorded(items[1]), name);
  }
});
