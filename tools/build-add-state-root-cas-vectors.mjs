// Freeze add-checkpoint candidate responses and size-plus-root persistence cases.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const rootBytes = readFileSync(new URL('../vectors/add-state-root.json', import.meta.url));
const rootVector = JSON.parse(rootBytes);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const first = source.cases.find(item => item.id === 'add-first-cosign-0-to-7');
if (!first || first.wireBytes !== 206 || first.status !== 200) throw new Error('zero source');
const zeroRequest = Buffer.from(first.wireUtf8Hex, 'hex');
const zeroSuccess = Buffer.from(first.responseUtf8Hex, 'hex');
const extendRequest = Buffer.from(rootVector.request.utf8Hex, 'hex');
const extendSuccess = Buffer.from(rootVector.success.utf8Hex, 'hex');
if (extendRequest.length !== 432 || extendSuccess.length !== 6218 || zeroSuccess.length !== 6218)
  throw new Error('signed source lengths');
const emptyRoot = createHash('sha256').digest('hex');
if (emptyRoot !== source.roots['0']) throw new Error('empty root source');
const origin = source.log.origin;
const oldRoot = source.roots['7'];
const wrongRoot = Buffer.alloc(32).toString('hex');
const firstRecordRoot = source.roots['7'];
const extendedRecordRoot = source.roots['13'];
const vector = {
  schemaVersion: 1,
  wireProfile: source.wireProfile,
  sourceAddVectorSha256: sha(sourceBytes),
  sourceStateRootVectorSha256: sha(rootBytes),
  witness: source.witness,
  log: source.log,
  roots: { emptyHex: emptyRoot, old7Hex: oldRoot, wrongHex: wrongRoot,
    firstNew7Hex: firstRecordRoot, extendNew13Hex: extendedRecordRoot },
  storage: { previousRootBytes: 32, underlyingBytes: 32, byteOffset: 0,
    distinctFromNewRoot: true, canonicalZeroStableAcrossSigner: true },
  wires: {
    first: { request: encoded(zeroRequest), candidateResponse: encoded(zeroSuccess) },
    extend: { request: encoded(extendRequest), candidateResponse: encoded(extendSuccess) },
  },
  cases: [
    { id: 'add-root-cas-same-size-and-root', wire: 'extend', stateSize: '7', stateRoot: 'old7',
      currentOrigin: origin, currentSize: '7', currentRoot: 'old7', expectedPreviousRoot: 'old7',
      committed: true, releasedResponse: 'extend', signerCalls: 1 },
    { id: 'add-root-cas-same-size-different-root', wire: 'extend', stateSize: '7', stateRoot: 'old7',
      currentOrigin: origin, currentSize: '7', currentRoot: 'wrong', expectedPreviousRoot: 'old7',
      committed: false, releasedResponse: null, signerCalls: 1 },
    { id: 'add-root-cas-size-changed', wire: 'extend', stateSize: '7', stateRoot: 'old7',
      currentOrigin: origin, currentSize: '8', currentRoot: 'old7', expectedPreviousRoot: 'old7',
      committed: false, releasedResponse: null, signerCalls: 1 },
    { id: 'add-root-cas-origin-changed', wire: 'extend', stateSize: '7', stateRoot: 'old7',
      currentOrigin: 'different.example', currentSize: '7', currentRoot: 'old7', expectedPreviousRoot: 'old7',
      committed: false, releasedResponse: null, signerCalls: 1 },
    { id: 'add-root-cas-zero-empty-root', wire: 'first', stateSize: '0', stateRoot: null,
      currentOrigin: origin, currentSize: '0', currentRoot: 'empty', expectedPreviousRoot: 'empty',
      committed: true, releasedResponse: 'first', signerCalls: 1 },
    { id: 'add-root-cas-zero-changed-root', wire: 'first', stateSize: '0', stateRoot: null,
      currentOrigin: origin, currentSize: '0', currentRoot: 'wrong', expectedPreviousRoot: 'empty',
      committed: false, releasedResponse: null, signerCalls: 1 },
    { id: 'add-root-cas-private-root-copy', wire: 'extend', stateSize: '7', stateRoot: 'old7',
      currentOrigin: origin, currentSize: '7', currentRoot: 'old7', expectedPreviousRoot: 'old7',
      mutateCallerRootAfterCandidate: true, committed: true, releasedResponse: 'extend', signerCalls: 1 },
  ],
};
for (const item of vector.cases) item.expected = item.committed ? 'COMMITTED' : 'DISCARDED';
writeFileSync(new URL('../vectors/add-state-root-cas.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
