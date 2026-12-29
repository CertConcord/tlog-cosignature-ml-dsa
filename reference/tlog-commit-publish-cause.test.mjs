import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { policyOf } from './checkpoint-follow-fixtures.mjs';
import { verifyInconsistency } from './checkpoint-follow.mjs';
import { subtreeInput } from './extension.mjs';
import { expectedOf, runCase } from './tlog-commit-publish-cause-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-commit-publish-cause.json', import.meta.url)));
const signatures = new Map(Object.values(vector.lines).map(({ checkpoint, timestamp, text }) => {
  const { origin, size, rootHex } = vector.checkpoints[checkpoint];
  const input = subtreeInput({ name: vector.origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [input.toString('hex'), Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12)];
}));
const signer = input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input');

assert.equal(vector.cases.length, 59);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome, errors } = await runCase(vector, item, signer);
  assert.deepEqual(outcome, { answers: item.answers, state: item.state, publishedSha256: item.publishedSha256 });
  assert.equal(expectedOf(outcome), item.expected);
  for (const error of errors) if (error?.cause?.code === 'TLOG_PUBLISH_FORK') {
    const { stored, received } = verifyInconsistency(error.cause.evidence, policyOf(vector, item.policy));
    assert.deepEqual([stored.logs.length, received.logs.length], [1, 1]);
  }
});
