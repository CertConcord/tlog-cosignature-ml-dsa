// Freeze exact raw bytes for the fixed-span and single-read subtree adapter.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sourceBytes = readFileSync(new URL('../vectors/raw-utf8-request.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const byId = id => source.cases.find(item => item.id === id);
const valid = Buffer.from(byId('raw-utf8-valid').bytesHex, 'hex');
const invalid = Buffer.from(byId('raw-utf8-invalid-byte').bytesHex, 'hex');
const grown = Buffer.concat([valid, Buffer.from([0xff])]);
const response = Buffer.from(source.response.wireAsciiHex, 'hex');
const overLimit = Buffer.alloc(1048577, 0x61);
if (sha(valid) !== byId('raw-utf8-valid').sha256 || sha(invalid) !== byId('raw-utf8-invalid-byte').sha256 ||
    sha(response) !== source.response.wireSha256) throw new Error('source bytes changed');

const wire = bytes => ({ utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) });
const vector = {
  schemaVersion: 1,
  wireProfile: source.wireProfile,
  sourceRawUtf8VectorSha256: sha(sourceBytes),
  witness: { name: source.name, publicSpkiHex: source.publicSpkiHex, at: source.at,
    origin: source.origin, signingInputHex: source.response.signingInputHex },
  wires: { valid: wire(valid), invalid: wire(invalid), grown: wire(grown) },
  growth: { viewOffset: 5, initialBackingBytes: valid.length + 5,
    maxBackingBytes: valid.length + 6, appendedHex: 'ff',
    admittedBytes: valid.length, grownViewBytes: grown.length },
  overLimit: { fillHex: '61', bytes: overLimit.length, sha256: sha(overLimit) },
  response: { asciiHex: response.toString('hex'), bytes: response.length, sha256: sha(response) },
  cases: [
    { id: 'subtree-raw-callback-single-read', wire: 'valid', expected: 'HTTP_200',
      originGetterReads: 1, signGetterReads: 1, signerCalls: 1 },
    { id: 'subtree-raw-sign-getter-substitution', wire: 'valid', expected: 'HTTP_200',
      signGetterReads: 1, signerCalls: 1 },
    { id: 'subtree-raw-growing-shared-view', wire: 'valid', expected: 'HTTP_200',
      decodedBytes: valid.length, grownViewBytes: grown.length, signerCalls: 1 },
    { id: 'subtree-raw-invalid-utf8', wire: 'invalid', expected: 'HTTP_400', signerCalls: 0 },
    { id: 'subtree-raw-over-limit', wire: 'overLimit', expected: 'HTTP_400', signerCalls: 0 },
  ],
};
writeFileSync(new URL('../vectors/raw-subtree-adapter.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
console.log('raw subtree adapter vectors', vector.cases.length,
  valid.length, grown.length, response.length);
