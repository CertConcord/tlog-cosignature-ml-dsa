// Freeze one checkpoint carrying a C2SP ML-DSA-44 cosignature and an experimental
// ML-DSA-87 cosignature from the same cosigner name over identical signed bytes.
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87KeyID, selectMlDsa87Key, subtreeInput, verifyCosignature } from '../reference/extension.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope } from '../reference/transport.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const leaf = Buffer.from('certconcord-mixed-parameter-set-leaf-v1', 'ascii');
const root = createHash('sha256').update(Buffer.concat([Buffer.from([0]), leaf])).digest();
const origin = 'log.example/mixed';
const name = 'witness.example/mixed';
const timestamp = 1700000000n;
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(timestamp);
const context = { name, origin, start: 0n, end: 1n, root, timestamp };
const input = subtreeInput(context);

const k44 = generateKeyPairSync('ml-dsa-44');
const k87 = generateKeyPairSync('ml-dsa-87');
const spki44 = k44.publicKey.export({ format: 'der', type: 'spki' });
const spki87 = k87.publicKey.export({ format: 'der', type: 'spki' });
const raw44 = spki44.subarray(-1312);
if (spki44.length !== 1334) throw new Error('unexpected ML-DSA-44 SPKI length');
const keyID44 = createHash('sha256').update(Buffer.concat([Buffer.from(name + '\n'), Buffer.from([0x06]), raw44])).digest().subarray(0, 4);
const hint87 = mlDsa87KeyID(name, k87.publicKey);
const sig44 = sign(null, input, { key: k44.privateKey, context: Buffer.alloc(0) });
const sig87 = sign(null, input, { key: k87.privateKey, context: Buffer.alloc(0) });
if (sig44.length !== 2420 || sig87.length !== 4627) throw new Error('unexpected signature length');
const line = (id, signature) => `— ${name} ${Buffer.concat([id, stamp, signature]).toString('base64')}\n`;
const body = `${origin}\n1\n${root.toString('base64')}\n\n`;
const note = body + line(keyID44, sig44) + line(hint87, sig87);
const candidates = [{ name, publicKey: k44.publicKey }, { name, publicKey: k87.publicKey }];

const parsed = parseCheckpointEnvelope(note);
if (parsed.signatures.length !== 2) throw new Error('signature count');
const [p44, p87] = parsed.signatures;
if (!p44.keyID.equals(keyID44) || !p87.keyID.equals(hint87)) throw new Error('key ID order');
if (!verify(null, input, { key: k44.publicKey, context: Buffer.alloc(0) }, p44.signature.subarray(8))) throw new Error('44 verify');
const selectedKey = selectMlDsa87Key(name, hint87, candidates);
if (selectedKey === k87.publicKey ||
    !selectedKey.export({ format: 'der', type: 'spki' }).equals(spki87) ||
    !verifyCosignature(context, p87.signature.subarray(8), selectedKey)) throw new Error('87 selection');
if (!verifyCosignature(context, p87.signature.subarray(8), k87.publicKey)) throw new Error('87 verify');

const outcome = fn => { try { return fn() ? 'VALID' : 'INVALID_SIGNATURE'; } catch (error) { return error.code ?? String(error); } };
const cases = [
  { id: 'mixed-mldsa87-selected-and-verified', keyID: 'hint87', signature: 'sig87',
    actual: outcome(() => verifyCosignature(context, sig87, selectMlDsa87Key(name, hint87, candidates))) },
  { id: 'mixed-mldsa44-key-id-not-selected', keyID: 'keyID44', signature: 'sig44',
    actual: outcome(() => selectMlDsa87Key(name, keyID44, candidates)) },
  { id: 'mixed-mldsa44-signature-under-mldsa87-hint', keyID: 'hint87', signature: 'sig44',
    actual: outcome(() => verifyCosignature(context, sig44, selectMlDsa87Key(name, hint87, candidates))) },
  { id: 'mixed-mldsa87-signature-under-mldsa44-key-id', keyID: 'keyID44', signature: 'sig87',
    actual: outcome(() => selectMlDsa87Key(name, keyID44, candidates)) },
];
const expected = { 'mixed-mldsa87-selected-and-verified': 'VALID', 'mixed-mldsa44-key-id-not-selected': 'NOTE_KEY_UNKNOWN',
  'mixed-mldsa44-signature-under-mldsa87-hint': 'INVALID_SIGNATURE', 'mixed-mldsa87-signature-under-mldsa44-key-id': 'NOTE_KEY_UNKNOWN' };
for (const item of cases) if (item.actual !== expected[item.id]) throw new Error(`${item.id}: ${item.actual}`);
for (const id of [keyID44, hint87]) assertCheckpointLogSignature(note, { name, keyID: id });

const vector = {
  schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  name, origin, leafAscii: leaf.toString('ascii'), rootHex: root.toString('hex'), timestamp: Number(timestamp),
  signedInputHex: input.toString('hex'),
  mlDsa44: { spkiHex: spki44.toString('hex'), keyIDHex: keyID44.toString('hex'), signatureHex: sig44.toString('hex') },
  mlDsa87: { spkiHex: spki87.toString('hex'), keyHintHex: hint87.toString('hex'), signatureHex: sig87.toString('hex') },
  note: { bytes: Buffer.byteLength(note), sha256: hash(Buffer.from(note)), signatureOrder: ['mlDsa44', 'mlDsa87'] },
  cases: cases.map(({ id, keyID, signature, actual }) => ({ id, keyID, signature, expected: actual })),
};
writeFileSync(new URL('../vectors/mixed-parameter-set-checkpoint.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('mixed parameter-set vectors', Buffer.byteLength(note), cases.map(item => `${item.id}:${item.actual}`).join(' '));
