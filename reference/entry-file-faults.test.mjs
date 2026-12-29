import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runEntryFileCase } from './entry-file-faults-fixtures.mjs';
import { subtreeInput } from './extension.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/entry-file-faults.json', import.meta.url)));
const signatures = new Map(Object.entries(vector.checkpoints).map(([id, { size, rootHex, timestamp, text }]) => {
  const { origin } = vector;
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [input.toString('hex'), { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input');
const counts = {};
for (const item of vector.cases) counts[item.call] = (counts[item.call] ?? 0) + 1;
assert.deepEqual(counts, { commitAppend: 16, entriesFromTiles: 2, encodeSubtreeRequest: 7 });
assert.equal(new Set(vector.cases.map(({ id }) => id)).size, 25);

for (const item of vector.cases) test(item.id, async () => {
  const { expected, ...outcome } = await runEntryFileCase(vector, item, signer);
  assert.equal(expected, item.expected);
  const fields = { commitAppend: ['answers', 'events'], entriesFromTiles: ['path', 'index'],
    encodeSubtreeRequest: expected === 'VALID' ? ['bytes', 'parsed'] : [] };
  assert.deepEqual(outcome, Object.fromEntries(fields[item.call].map(key => [key, item[key]])));
});
