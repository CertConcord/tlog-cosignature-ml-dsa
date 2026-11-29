// Freeze a mathematically valid zero-timestamp ML-DSA-87 checkpoint cosignature and its
// byte identity with the [0, size) subtree cosignature over the same root.
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from '../reference/extension.mjs';
import { encodeSubtreeRequest, verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeResponse } from '../reference/transport.mjs';
import { processSignSubtree } from '../reference/http.mjs';
import { treeHash, leafHash } from './merkle-consistency-tree.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceBytes = readFileSync(new URL('../vectors/subtree-live-sign.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const privateKey = createPrivateKey({ key: Buffer.from(source.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey);
const name = source.witness.name;
const origin = 'log.example/timestamp-zero';
const leaves = Array.from({ length: 5 }, (_, index) => leafHash(Buffer.from(`certconcord-timestamp-zero-leaf-${index}`, 'ascii')));
const size = 5n;
const root = treeHash(leaves);
const at = 1700000000;
const mldsa = message => sign(null, message, { key: privateKey, context: Buffer.alloc(0) });
const hint = mlDsa87KeyID(name, publicKey);

function cosign(timestamp) {
  const context = { name, origin, start: 0n, end: size, root, timestamp };
  const input = subtreeInput(context);
  const signature = mldsa(input);
  if (!verifyCosignature(context, signature, publicKey)) throw new Error('cosignature');
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(timestamp);
  const line = `— ${name} ${Buffer.concat([hint, stamp, signature]).toString('base64')}\n`;
  return { input, signature, line, note: `${origin}\n${size}\n${root.toString('base64')}\n\n${line}` };
}
const zero = cosign(0n);
const fresh = cosign(BigInt(at));

// The zero-timestamp checkpoint input is the [0, size) subtree cosignature input.
const subtreeInputZero = subtreeInput({ name, origin, start: 0n, end: size, root, timestamp: 0n });
if (!zero.input.equals(subtreeInputZero)) throw new Error('input identity');
const request = text => encodeSubtreeRequest({ start: 0n, end: size, root, proof: [], checkpoint: text });
const freshRequest = request(fresh.note);
// The zero-timestamp signature is a valid subtree cosignature response for [0, size).
const response = zero.signature.toString('base64') + '\n';
verifySubtreeResponse(freshRequest, response, { name, publicKey, at });

const witness = { name, publicKey, at };
const outcome = fn => { try { fn(); return 'VALID'; } catch (error) { return error.code; } };
const zeroRequest = `subtree 0 ${size}\n${root.toString('base64')}\n\n${zero.note}`;
const results = {
  checkpointZero: outcome(() => verifySubtreeCheckpoint(zero.note, witness)),
  checkpointFresh: outcome(() => verifySubtreeCheckpoint(fresh.note, witness)),
  requestZero: outcome(() => verifySubtreeRequest(zeroRequest, witness)),
  requestFresh: outcome(() => verifySubtreeRequest(freshRequest, witness)),
};
const settings = { ...witness, originKnown: value => value === origin, sign: mldsa };
results.httpZero = processSignSubtree(zeroRequest, settings).status;
results.httpFresh = processSignSubtree(freshRequest, settings).status;
const expected = { checkpointZero: 'CHECKPOINT_TIMESTAMP_ZERO', checkpointFresh: 'VALID', requestZero: 'CHECKPOINT_TIMESTAMP_ZERO',
  requestFresh: 'VALID', httpZero: 403, httpFresh: 200 };
for (const [key, value] of Object.entries(expected)) if (results[key] !== value) throw new Error(`${key}: ${results[key]}`);

const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sources: { sourceLiveVectorSha256: hash(sourceBytes) },
  witness: { name, spkiHex: source.witness.spkiHex, keyHintHex: hint.toString('hex'), at },
  origin, leafPrefixAscii: 'certconcord-timestamp-zero-leaf-', size: Number(size), rootHex: root.toString('hex'),
  zero: { signedInputHex: zero.input.toString('hex'), signatureHex: zero.signature.toString('hex'), noteSha256: hash(Buffer.from(zero.note)) },
  fresh: { signedInputHex: fresh.input.toString('hex'), signatureHex: fresh.signature.toString('hex'), noteSha256: hash(Buffer.from(fresh.note)) },
  subtreeInputHex: subtreeInputZero.toString('hex'),
  cases: [
    { id: 'checkpoint-timestamp-zero', target: 'verifySubtreeCheckpoint', timestamp: 0, expected: 'CHECKPOINT_TIMESTAMP_ZERO' },
    { id: 'checkpoint-timestamp-fresh', target: 'verifySubtreeCheckpoint', timestamp: at, expected: 'VALID' },
    { id: 'request-timestamp-zero', target: 'verifySubtreeRequest', timestamp: 0, expected: 'CHECKPOINT_TIMESTAMP_ZERO' },
    { id: 'request-timestamp-zero-http', target: 'processSignSubtree', timestamp: 0, expected: 'HTTP_403' },
    { id: 'add-checkpoint-response-timestamp-zero', target: 'postAddCheckpoint', timestamp: 0, expected: 'CHECKPOINT_TIMESTAMP_ZERO' },
  ],
};
writeFileSync(new URL('../vectors/checkpoint-timestamp-zero.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('timestamp-zero vectors', JSON.stringify(results));
