// Freeze calls whose input only one condition of the code refuses, and good calls to compare.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { runCase, sourceVectors } from '../reference/refusal-conditions-fixtures.mjs';

const empty = createHash('sha256').digest('hex'), wrong = '01'.repeat(32);
const trees = { call: 'verifyConsistency', oldSize: '0', newSize: '0' };
const cases = [
  ['proof-file-without-empty-line', 'TLOG_PROOF_SYNTAX', { call: 'parseTlogProof', text: 'c2sp.org/tlog-proof@v1\nindex 0\n' }],
  ['subtree-request-without-root-line', 'SUBTREE_BASE64', { call: 'parseSubtreeRequest', text: 'subtree 0 1\n\nx' }],
  ['witness-reply', 'VERIFIED', { call: 'postAddCheckpoint' }],
  ['witness-reply-with-one-more-character', 'ADD_CHECKPOINT_RESPONSE', { call: 'postAddCheckpoint', after: 'x' }],
  ['witness-reply-with-cr-in-the-line-of-another-key', 'ADD_CHECKPOINT_RESPONSE', { call: 'postAddCheckpoint', before: 'other\r\n' }],
  ['subtree-reply', 'VERIFIED', { call: 'postSignSubtree' }],
  ['subtree-reply-with-high-bit-in-first-byte', 'SUBTREE_RESPONSE_ENCODING', { call: 'postSignSubtree', highBitAt: 0 }],
  ['subtree-reply-with-high-bit-in-last-base64-byte', 'SUBTREE_RESPONSE_ENCODING', { call: 'postSignSubtree', highBitAt: 6171 }],
  ['verifier-key-with-one-plus-sign', 'VERIFIER_KEY', { call: 'parseVerifierKey', role: 'log', text: 'ab+deadbeefA' }],
  ['consistency-of-empty-trees', 'ACCEPTED', { ...trees, oldRootHex: empty, newRootHex: empty }],
  ['consistency-of-empty-trees-with-one-wrong-root', 'REFUSED', { ...trees, oldRootHex: wrong, newRootHex: wrong }],
].map(([id, expected, input]) => ({ id: `refusal-conditions-${id}`, expected, input }));
for (const { id, expected, input } of cases) assert.equal(await runCase(input), expected, id);
const vector = { schemaVersion: 1, scope: 'Input that only one condition of the code refuses', sourceVectors, cases };
writeFileSync(new URL('../vectors/refusal-conditions.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
