// Freeze raw HTTP request bodies for strict UTF-8 decoding in the experimental profile.
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { encodeSubtreeRequest, encodeSubtreeResponse, verifySubtreeRequest,
  verifySubtreeResponse } from '../reference/transport.mjs';
import { processSignSubtree, processSignSubtreeBytes } from '../reference/http.mjs';

const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const spki = Buffer.from(source.witness.spkiHex, 'hex');
const publicKey = createPublicKey({ key: spki, type: 'spki', format: 'der' });
const privateKey = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'),
  type: 'pkcs8', format: 'der' });
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const leaf = Buffer.from('certconcord-raw-utf8-request-leaf-v1', 'ascii');
const root = createHash('sha256').update(Buffer.concat([Buffer.from([0]), leaf])).digest();
const timestamp = 1700000000n;
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(timestamp);
const name = 'witness.example/�';
const origin = 'log.example/raw';
const at = Number(timestamp);
const mldsa = message => sign(null, message, { key: privateKey, context: Buffer.alloc(0) });

const hint = mlDsa87KeyID(name, publicKey);
const checkpointInput = subtreeInput({ name, origin, start: 0n, end: 1n, root, timestamp });
const checkpointSignature = mldsa(checkpointInput);
if (checkpointSignature.length !== 4627) throw new Error('unexpected ML-DSA-87 signature length');
const note = `${origin}\n1\n${root.toString('base64')}\n\n` +
  `— ${name} ${Buffer.concat([hint, stamp, checkpointSignature]).toString('base64')}\n`;
const request = encodeSubtreeRequest({ start: 0n, end: 1n, root, proof: [], checkpoint: note });
verifySubtreeRequest(request, { name, publicKey, at });
const valid = Buffer.from(request, 'utf8');
const replacement = Buffer.from('efbfbd', 'hex');
const offset = valid.indexOf(replacement);
if (offset < 0 || offset !== valid.lastIndexOf(replacement)) throw new Error('ambiguous U+FFFD encoding');
const substitute = bytes => Buffer.concat([valid.subarray(0, offset), Buffer.from(bytes, 'hex'),
  valid.subarray(offset + replacement.length)]);

const variants = [
  { id: 'raw-utf8-valid', mutation: null, bytes: valid, status: 200, expected: 'HTTP_200' },
  { id: 'raw-utf8-invalid-byte', mutation: 'U+FFFD encoding replaced by FF',
    bytes: substitute('ff'), status: 400, expected: 'HTTP_400' },
  { id: 'raw-utf8-surrogate', mutation: 'U+FFFD encoding replaced by surrogate encoding ED A0 80',
    bytes: substitute('eda080'), status: 400, expected: 'HTTP_400' },
  { id: 'raw-utf8-overlong', mutation: 'U+FFFD encoding replaced by overlong encoding E0 80 80',
    bytes: substitute('e08080'), status: 400, expected: 'HTTP_400' },
  { id: 'raw-utf8-truncated', mutation: 'U+FFFD encoding truncated to EF BF',
    bytes: substitute('efbf'), status: 400, expected: 'HTTP_400' },
  { id: 'raw-utf8-bom', mutation: 'byte order mark EF BB BF prepended',
    bytes: Buffer.concat([Buffer.from('efbbbf', 'hex'), valid]), status: 400, expected: 'HTTP_400' },
];

let responseSignature;
const settings = {
  name, publicKey, at, originKnown: value => value === origin,
  sign(message) { responseSignature = mldsa(message); return responseSignature; },
};
for (const item of variants) {
  const result = processSignSubtreeBytes(item.bytes, settings);
  if (result.status !== item.status) throw new Error(`${item.id}: ${result.status}`);
  if (item.status === 200) item.response = result.body;
}
// A lossy decoder would turn the invalid byte back into the signed U+FFFD text.
const lossy = variants[1].bytes.toString('utf8');
if (lossy !== request || processSignSubtree(lossy, settings).status !== 200)
  throw new Error('lossy decoding premise changed');
const response = variants[0].response;
verifySubtreeResponse(request, response, { name, publicKey, at });
if (response !== encodeSubtreeResponse(Buffer.from(response.trimEnd(), 'base64')))
  throw new Error('response encoding changed');

const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sources: { sourceLiveVectorSha256: hash(sourceBytes) },
  publicSpkiHex: spki.toString('hex'), publicSpkiSha256: hash(spki),
  name, nameUtf8Hex: Buffer.from(name).toString('hex'), origin,
  keyHintHex: hint.toString('hex'), leafAscii: leaf.toString('ascii'), rootHex: root.toString('hex'),
  timestamp: Number(timestamp), at,
  checkpointInputHex: checkpointInput.toString('hex'),
  checkpointSignatureHex: checkpointSignature.toString('hex'),
  replacedOffset: offset,
  cases: variants.map(item => ({ id: item.id, mutation: item.mutation, status: item.status,
    expected: item.expected, bytesHex: item.bytes.toString('hex'), bytes: item.bytes.length,
    sha256: hash(item.bytes) })),
  response: { wireAsciiHex: Buffer.from(response, 'ascii').toString('hex'),
    wireBytes: Buffer.byteLength(response), wireSha256: hash(Buffer.from(response, 'ascii')),
    signingInputHex: subtreeInput({ name, origin, start: 0n, end: 1n, root, timestamp: 0n }).toString('hex') },
};
const target = new URL('../vectors/raw-utf8-request.json', import.meta.url);
writeFileSync(target, JSON.stringify(vector, null, 2) + '\n');
console.log('raw UTF-8 request vectors', variants.map(item => `${item.id}:${item.bytes.length}`).join(' '));
