import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { expectedOf, runCase, sourceVectors } from './evidence-after-fault-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/evidence-after-fault.json', import.meta.url)));

assert.equal(vector.cases.length, 67);
test('the source vectors of the cases with a fault are unchanged', () => assert.deepEqual(vector.sourceVectors, sourceVectors));
for (const { outcome: frozen, expected, ...item } of vector.cases) test(item.id, { timeout: 60000 }, async () => {
  const outcome = await runCase(item);
  assert.deepEqual({ expected: expectedOf(outcome), outcome }, { expected, outcome: frozen });
});
