import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { messageOf, outcomeOf } from './tlog-policy-mldsa87-log-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-policy-mldsa87-log.json', import.meta.url)));
const key = createPublicKey({ key: Buffer.from(vector.spkiHex, 'hex'), format: 'der', type: 'spki' });

assert.equal(vector.cases.length, 9);
for (const { expected, noteSha256, ...item } of vector.cases) test(item.id, () => {
  assert.deepEqual(outcomeOf(vector, item), { expected, noteSha256 });
  // The signature is correct for the bytes and the context that the case names.
  const { line } = item, context = Buffer.from(line.signed.contextHex ?? '', 'hex');
  assert.equal(verify(null, messageOf(vector, line), { key, context }, Buffer.from(line.signature, 'base64')), true);
});
