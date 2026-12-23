// Freeze multi-signature checkpoint envelopes around the generic signature-count bound.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from '../reference/extension.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope } from '../reference/transport.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const leaf = Buffer.from('certconcord-checkpoint-signature-count-leaf-v1', 'ascii');
const root = createHash('sha256').update(Buffer.concat([Buffer.from([0]), leaf])).digest();
const origin = 'log.example/signature-count';
const timestamp = 1700000000n;
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(timestamp);
const body = `${origin}\n1\n${root.toString('base64')}\n\n`;

const witnesses = Array.from({ length: 16 }, (_, index) => {
  const name = `witness-${String(index).padStart(2, '0')}.example`;
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  const input = subtreeInput({ name, origin, start: 0n, end: 1n, root, timestamp });
  const signature = sign(null, input, { key: privateKey, context: Buffer.alloc(0) });
  if (signature.length !== 4627 || !verifyCosignature({ name, origin, start: 0n, end: 1n, root, timestamp }, signature, publicKey))
    throw new Error('cosignature generation failed');
  const hint = mlDsa87KeyID(name, publicKey);
  return { name, publicKey, spki: publicKey.export({ format: 'der', type: 'spki' }), hint, input, signature,
    line: `— ${name} ${Buffer.concat([hint, stamp, signature]).toString('base64')}\n` };
});
const signed = witnesses.map(item => item.line).join('');
const filler = count => Array.from({ length: count }, (_, index) => `— extra-${index} AAAAAAA=\n`).join('');
const variants = [
  { id: 'envelope-16-mldsa87-cosignatures', lines: signed, signatureLineCount: 16, expected: 'VALID' },
  { id: 'envelope-64-signature-lines', lines: signed + filler(48), signatureLineCount: 64, expected: 'VALID' },
  { id: 'envelope-65-signature-lines', lines: signed + filler(49), signatureLineCount: 65, expected: 'CHECKPOINT_SIGNATURE_LIMIT' },
  { id: 'envelope-10000-signature-lines', lines: filler(10000), signatureLineCount: 10000, expected: 'CHECKPOINT_SIGNATURE_LIMIT' },
];

const original = Buffer.from;
for (const item of variants) {
  item.note = body + item.lines;
  let decodes = 0;
  Buffer.from = function (...args) { if (args[1] === 'base64') decodes++; return original.apply(Buffer, args); };
  try {
    const parsed = parseCheckpointEnvelope(item.note);
    if (item.expected !== 'VALID' || parsed.signatures.length !== item.signatureLineCount) throw new Error(item.id);
  } catch (error) {
    if (error.code !== item.expected) throw error;
  } finally {
    Buffer.from = original;
  }
  item.base64Decodes = decodes;
}
const sixteen = parseCheckpointEnvelope(variants[0].note);
for (const [index, item] of witnesses.entries()) {
  const parsed = sixteen.signatures[index];
  if (parsed.name !== item.name || !parsed.keyID.equals(item.hint)) throw new Error('signature order changed');
  if (!verifyCosignature({ name: item.name, origin, start: 0n, end: 1n, root, timestamp },
    parsed.signature.subarray(8), item.publicKey)) throw new Error('parsed cosignature failed');
  assertCheckpointLogSignature(variants[0].note, { name: item.name, keyID: item.hint });
}

const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  maxSignatureLines: 64, minimumRequiredBySignedNote: 16,
  origin, leafAscii: leaf.toString('ascii'), rootHex: root.toString('hex'), timestamp: Number(timestamp),
  bodyUtf8Hex: Buffer.from(body).toString('hex'),
  witnesses: witnesses.map(item => ({ name: item.name, spkiHex: item.spki.toString('hex'), keyHintHex: item.hint.toString('hex'),
    signedInputHex: item.input.toString('hex'), signatureHex: item.signature.toString('hex') })),
  filler: { namePrefix: 'extra-', payloadBase64: 'AAAAAAA=' },
  cases: variants.map(item => ({ id: item.id, signatureLineCount: item.signatureLineCount, expected: item.expected,
    noteBytes: Buffer.byteLength(item.note), noteSha256: hash(Buffer.from(item.note)), base64Decodes: item.base64Decodes })),
};
writeFileSync(new URL('../vectors/checkpoint-signature-count.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('checkpoint signature-count vectors', variants.map(item => `${item.id}:${Buffer.byteLength(item.note)}:${item.base64Decodes}`).join(' '));
