import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCase } from './quorum-algorithm-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/quorum-algorithm.json', import.meta.url)));
assert.equal(vector.cases.length, 69);
for (const item of vector.cases) test(item.id, async ({ mock }) => {
  assert.deepEqual(await runCase(vector, item, mock), { expected: item.expected, ...item.result });
});
