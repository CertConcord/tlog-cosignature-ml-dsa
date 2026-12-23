// Freeze the authenticated request and state-root admission boundary.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const source = readFileSync(new URL('../vectors/add-state-domain.json', import.meta.url));
const base = JSON.parse(source);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const request = Buffer.from(base.request.utf8Hex, 'hex');
const success = Buffer.from(base.success.utf8Hex, 'hex');
if (request.length !== 432 || sha(request) !== '2a9f9a11773d5b07b37b842d8870444c8a86aa4e95c2a3a19cc1b1f99d1c837b')
  throw new Error('request source');
if (success.length !== 6218 || sha(success) !== 'b87d563f61bf57d9c8f47e099cebfeede32f6348602d10a0ca2aa6d2df2638f2')
  throw new Error('response source');
const response = size => encoded(Buffer.from(`${size}\n`));
const noResponse = { utf8Hex: '', bytes: 0, sha256: sha(Buffer.alloc(0)) };
const vector = {
  schemaVersion: 1,
  wireProfile: base.wireProfile,
  sourceAddStateDomainVectorSha256: sha(source),
  witness: base.witness,
  log: base.log,
  roots: { ...base.roots, wrongHex: Buffer.alloc(32).toString('hex'),
    shortHex: Buffer.from(base.roots.old7Hex, 'hex').subarray(0, 31).toString('hex') },
  request: encoded(request),
  success: encoded(success),
  cases: [
    { id: 'add-state-root-stable', stateSize: '7', rootsReturned: ['old7', 'old7'],
      expected: 'HTTP_200', expectedResponse: encoded(success), rootReads: 1, signerCalls: 1 },
    { id: 'add-state-root-valid-then-wrong', stateSize: '7', rootsReturned: ['old7', 'wrong'],
      expected: 'HTTP_200', expectedResponse: encoded(success), rootReads: 1, signerCalls: 1 },
    { id: 'add-state-root-wrong-then-valid', stateSize: '7', rootsReturned: ['wrong', 'old7'],
      expected: 'HTTP_422', expectedResponse: noResponse, rootReads: 1, signerCalls: 0 },
    { id: 'add-state-root-short', stateSize: '7', rootsReturned: ['short'],
      expected: 'ADD_CHECKPOINT_POLICY', expectedResponse: null, rootReads: 1, signerCalls: 0 },
    { id: 'add-state-root-spoofed-buffer', stateSize: '7', rootsReturned: ['spoof'],
      expected: 'ADD_CHECKPOINT_POLICY', expectedResponse: null, rootReads: 1, signerCalls: 0 },
    { id: 'add-state-root-proxy', stateSize: '7', rootsReturned: ['proxy'],
      expected: 'ADD_CHECKPOINT_POLICY', expectedResponse: null, rootReads: 1, signerCalls: 0 },
    { id: 'add-state-root-offset-buffer', stateSize: '7', rootsReturned: ['offset'],
      expected: 'HTTP_200', expectedResponse: encoded(success), rootReads: 1, signerCalls: 1 },
    { id: 'add-state-root-conflict', stateSize: '8', rootsReturned: ['old7'],
      expected: 'HTTP_409', expectedResponse: response('8'), rootReads: 1, signerCalls: 0 },
    { id: 'add-state-root-invalid-conflict', stateSize: '8', rootsReturned: ['short'],
      expected: 'ADD_CHECKPOINT_POLICY', expectedResponse: null, rootReads: 1, signerCalls: 0 },
    { id: 'add-state-root-zero', stateSize: '0', rootsReturned: ['unread'],
      expected: 'HTTP_409', expectedResponse: response('0'), rootReads: 0, signerCalls: 0 },
  ],
};
writeFileSync(new URL('../vectors/add-state-root.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
