// Freeze byte-level state-root extent cases over an existing authenticated request.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sourceBytes = readFileSync(new URL('../vectors/add-state-root.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const sha = value => createHash('sha256').update(value).digest('hex');
const request = Buffer.from(source.request.utf8Hex, 'hex');
const success = Buffer.from(source.success.utf8Hex, 'hex');
assert.equal(request.length, 432);
assert.equal(success.length, 6218);
assert.equal(sha(request), source.request.sha256);
assert.equal(sha(success), source.success.sha256);
const conflict = Buffer.from('8\n', 'ascii');
const vector = {
  schemaVersion: 1,
  source: { path: 'vectors/add-state-root.json', sha256: sha(sourceBytes) },
  witness: source.witness,
  log: source.log,
  rootHex: source.roots.old7Hex,
  request: source.request,
  success: source.success,
  conflict: { utf8Hex: conflict.toString('hex'), bytes: conflict.length, sha256: sha(conflict) },
  cases: [
    { id: 'add-root-extent-ordinary-success', stateSize: '7', source: 'ordinary', expected: 'HTTP_200', rootReads: 1, signerCalls: 1 },
    { id: 'add-root-extent-offset-stable', stateSize: '7', source: 'offset-stable', expected: 'HTTP_200', rootReads: 1, signerCalls: 1 },
    { id: 'add-root-extent-growing-success', stateSize: '7', source: 'growing-offset', expected: 'HTTP_200', rootReads: 1, signerCalls: 1 },
    { id: 'add-root-extent-shrinking-success', stateSize: '7', source: 'shrinking-offset', expected: 'ADD_CHECKPOINT_POLICY', rootReads: 1, signerCalls: 0 },
    { id: 'add-root-extent-growing-conflict', stateSize: '8', source: 'growing-offset', expected: 'HTTP_409', rootReads: 1, signerCalls: 0 },
    { id: 'add-root-extent-shrinking-conflict', stateSize: '8', source: 'shrinking-offset', expected: 'ADD_CHECKPOINT_POLICY', rootReads: 1, signerCalls: 0 },
  ],
};
writeFileSync(new URL('../vectors/add-root-extent.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('root extent vectors', vector.cases.map(item => item.id).join(' '));
