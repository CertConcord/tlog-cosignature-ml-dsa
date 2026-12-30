import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCase, sourceVectors } from './fork-proof-limit-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/fork-proof-limit.json', import.meta.url)));

assert.deepEqual(vector.sourceVectors, sourceVectors);
assert.equal(new Set(vector.cases.map(({ id }) => id)).size, vector.cases.length);
for (const { id, expected, details, input } of vector.cases) test(id, { timeout: 60000 }, async () =>
  assert.deepEqual(await runCase(vector, { ...input, id }), { expected, ...details }));
