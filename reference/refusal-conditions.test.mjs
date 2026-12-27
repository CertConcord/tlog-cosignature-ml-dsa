import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runCase, sourceVectors } from './refusal-conditions-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/refusal-conditions.json', import.meta.url)));

assert.deepEqual(vector.sourceVectors, sourceVectors);
assert.equal(new Set(vector.cases.map(({ id }) => id)).size, vector.cases.length);
for (const { id, expected, input } of vector.cases) test(id, { timeout: 60000 }, async () => assert.equal(await runCase(input), expected));
