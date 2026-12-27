import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { admissions, runEntry, runSteps, signature } from './ed25519-small-order-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/ed25519-small-order.json', import.meta.url)));

assert.equal(new Set(vector.cases.map(({ id }) => id)).size, vector.cases.length);
for (const item of vector.cases) test(item.id, { timeout: 60000 }, async () => {
  if (item.entry) assert.equal(String(await runEntry(item)), item.expected);
  else assert.deepEqual(await (item.repair ? runSteps(item) : item.R ? signature(item) : admissions(item.key, item.n)), item.outcome);
});
