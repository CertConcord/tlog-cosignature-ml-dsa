// Freeze an authenticated request and the local state-size domain boundary.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const source = readFileSync(new URL('../vectors/add-state-snapshot.json', import.meta.url));
const base = JSON.parse(source);
const request = Buffer.from(base.requestUtf8Hex, 'hex');
const success = Buffer.from(base.successUtf8Hex, 'hex');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
if (request.length !== 432 || hash(request) !== '2a9f9a11773d5b07b37b842d8870444c8a86aa4e95c2a3a19cc1b1f99d1c837b')
  throw new Error('request source');
if (success.length !== 6218 || hash(success) !== 'b87d563f61bf57d9c8f47e099cebfeede32f6348602d10a0ca2aa6d2df2638f2')
  throw new Error('response source');
const encoded = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: hash(bytes) });
const canonical = size => encoded(Buffer.from(`${size}\n`));
const vector = {
  schemaVersion: 1,
  wireProfile: base.wireProfile,
  sourceAddStateVectorSha256: hash(source),
  witness: base.witness,
  log: base.log,
  roots: base.roots,
  request: encoded(request),
  success: encoded(success),
  cases: [
    { id: 'add-state-size-negative', expected: 'ADD_CHECKPOINT_POLICY', stateSize: '-1',
      expectedResponse: null, historicalResponse: canonical('-1'), signerCalls: 0 },
    { id: 'add-state-size-over-u64', expected: 'ADD_CHECKPOINT_POLICY', stateSize: '18446744073709551616',
      expectedResponse: null, historicalResponse: canonical('18446744073709551616'), signerCalls: 0 },
    { id: 'add-state-size-zero', expected: 'HTTP_409', stateSize: '0',
      expectedResponse: canonical('0'), signerCalls: 0 },
    { id: 'add-state-size-eight', expected: 'HTTP_409', stateSize: '8',
      expectedResponse: canonical('8'), signerCalls: 0 },
    { id: 'add-state-size-max-u64', expected: 'HTTP_409', stateSize: '18446744073709551615',
      expectedResponse: canonical('18446744073709551615'), signerCalls: 0 },
    { id: 'add-state-size-seven', expected: 'HTTP_200', stateSize: '7',
      expectedResponse: encoded(success), previousSize: '7', signerCalls: 1 },
  ],
};
writeFileSync(new URL('../vectors/add-state-domain.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
