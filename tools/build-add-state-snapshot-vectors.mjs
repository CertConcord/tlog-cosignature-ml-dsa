// Freeze a signed add-checkpoint request and the effects of one state-size read.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const source = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const base = JSON.parse(source);
const item = base.cases.find(value => value.id === 'add-extend-7-to-13');
const request = Buffer.from(item.wireUtf8Hex, 'hex');
const response = Buffer.from(item.responseUtf8Hex, 'hex');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
if (request.length !== 432 || digest(request) !== '2a9f9a11773d5b07b37b842d8870444c8a86aa4e95c2a3a19cc1b1f99d1c837b')
  throw new Error('request source');
if (response.length !== 6218 || digest(response) !== 'b87d563f61bf57d9c8f47e099cebfeede32f6348602d10a0ca2aa6d2df2638f2')
  throw new Error('response source');
const vector = {
  schemaVersion: 1,
  wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sourceAddVectorSha256: digest(source),
  witness: { name: base.witness.name, spkiHex: base.witness.spkiHex, at: base.witness.at },
  log: { origin: base.log.origin, spkiHex: base.log.ed25519SpkiHex, keyIDHex: base.log.keyIDHex },
  roots: { old7Hex: base.roots[7], alternate8Hex: base.roots[8], new13Hex: base.roots[13] },
  requestUtf8Hex: request.toString('hex'), requestBytes: request.length, requestSha256: digest(request),
  successUtf8Hex: response.toString('hex'), successBytes: response.length, successSha256: digest(response),
  conflictUtf8Hex: Buffer.from('8\n').toString('hex'), conflictBytes: 2, conflictSha256: digest(Buffer.from('8\n')),
  cases: [
    { id: 'add-state-ordinary-size-7', expected: 'HTTP_200', stateSizeReads: [],
      previousSize: '7', response: 'success', signerCalls: 1 },
    { id: 'add-state-changing-size-7-then-99', expected: 'HTTP_200', stateSizeReads: ['7'],
      subsequentGetterValue: '99', previousSize: '7', response: 'success', signerCalls: 1 },
    { id: 'add-state-conflict-size-8-then-7', expected: 'HTTP_409', stateSizeReads: ['8'],
      subsequentGetterValue: '7', response: 'conflict', signerCalls: 0 },
    { id: 'add-state-invalid-size-string', expected: 'ADD_CHECKPOINT_POLICY', stateSizeReads: ['7-string'],
      subsequentGetterValue: '7', response: 'none', signerCalls: 0 },
  ],
};
writeFileSync(new URL('../vectors/add-state-snapshot.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
