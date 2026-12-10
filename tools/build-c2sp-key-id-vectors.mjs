// Freeze C2SP signed-note key IDs for the ML-DSA-44 and ML-DSA-87 public keys of the
// mixed parameter-set vector, using the raw public key and the signature type byte(s).
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { MLDSA87_PRIVATE_SIGNATURE_TYPE, mlDsa87C2spKeyID, mlDsa87C2spVerifierKey } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID } from '../reference/extension.mjs';

const sourcePath = 'vectors/mixed-parameter-set-checkpoint.json';
const sourceBytes = readFileSync(new URL('../' + sourcePath, import.meta.url));
const source = JSON.parse(sourceBytes);
const name = source.name;
const spki = { 'ml-dsa-44': Buffer.from(source.mlDsa44.spkiHex, 'hex'), 'ml-dsa-87': Buffer.from(source.mlDsa87.spkiHex, 'hex') };
const raw = {};
for (const [algorithm, der] of Object.entries(spki)) {
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== algorithm) throw new Error(algorithm);
  raw[algorithm] = key.export({ format: 'raw-public' });
  if (!der.subarray(der.length - raw[algorithm].length).equals(raw[algorithm])) throw new Error('raw tail ' + algorithm);
}
if (raw['ml-dsa-44'].length !== 1312 || raw['ml-dsa-87'].length !== 2592) throw new Error('raw length');

const privateType = MLDSA87_PRIVATE_SIGNATURE_TYPE;
const keyID = ({ parameterSet, separatorHex, typeHex, publicKeyEncoding }) => createHash('sha256').update(Buffer.concat([
  Buffer.from(name, 'utf8'), Buffer.from(separatorHex, 'hex'), Buffer.from(typeHex, 'hex'),
  publicKeyEncoding === 'raw' ? raw[parameterSet] : spki[parameterSet],
])).digest().subarray(0, 4);
const correct = {
  'ml-dsa-44': { parameterSet: 'ml-dsa-44', separatorHex: '0a', typeHex: '06', publicKeyEncoding: 'raw' },
  'ml-dsa-87': { parameterSet: 'ml-dsa-87', separatorHex: '0a', typeHex: privateType, publicKeyEncoding: 'raw' },
};
const expectedKeyID = { 'ml-dsa-44': keyID(correct['ml-dsa-44']), 'ml-dsa-87': keyID(correct['ml-dsa-87']) };
const key87 = createPublicKey({ key: spki['ml-dsa-87'], format: 'der', type: 'spki' });
if (!mlDsa87C2spKeyID(name, key87).equals(expectedKeyID['ml-dsa-87'])) throw new Error('reference key ID');
if (!expectedKeyID['ml-dsa-44'].equals(Buffer.from(source.mlDsa44.keyIDHex, 'hex'))) throw new Error('0x06 key ID differs from mixed vector');
const hint = mlDsa87KeyID(name, key87);
if (!hint.equals(Buffer.from(source.mlDsa87.keyHintHex, 'hex'))) throw new Error('experimental hint changed');
if (hint.equals(expectedKeyID['ml-dsa-87'])) throw new Error('hint equals C2SP key ID');

const derivations = [
  ['c2sp-key-id-mldsa44-type-06-raw', correct['ml-dsa-44']],
  ['c2sp-key-id-mldsa87-type-ff-raw', correct['ml-dsa-87']],
  ['c2sp-key-id-mldsa87-der-spki-instead-of-raw', { ...correct['ml-dsa-87'], publicKeyEncoding: 'spki' }],
  ['c2sp-key-id-mldsa87-marker-fe', { ...correct['ml-dsa-87'], typeHex: 'fe' + privateType.slice(2) }],
  ['c2sp-key-id-mldsa87-marker-06', { ...correct['ml-dsa-87'], typeHex: '06' }],
  ['c2sp-key-id-mldsa87-marker-without-identifier', { ...correct['ml-dsa-87'], typeHex: 'ff' }],
  ['c2sp-key-id-mldsa87-identifier-without-marker', { ...correct['ml-dsa-87'], typeHex: privateType.slice(2) }],
  ['c2sp-key-id-mldsa87-name-without-newline', { ...correct['ml-dsa-87'], separatorHex: '' }],
  ['c2sp-key-id-mldsa44-der-spki-instead-of-raw', { ...correct['ml-dsa-44'], publicKeyEncoding: 'spki' }],
  ['c2sp-key-id-mldsa44-name-without-newline', { ...correct['ml-dsa-44'], separatorHex: '' }],
];
const cases = derivations.map(([id, input]) => {
  const derived = keyID(input);
  return { id, ...input, keyIDHex: derived.toString('hex'),
    expected: derived.equals(expectedKeyID[input.parameterSet]) ? 'VALID' : 'KEY_ID_MISMATCH' };
});
const expected = new Map([['c2sp-key-id-mldsa44-type-06-raw', 'VALID'], ['c2sp-key-id-mldsa87-type-ff-raw', 'VALID']]);
for (const item of cases) if (item.expected !== (expected.get(item.id) ?? 'KEY_ID_MISMATCH')) throw new Error(item.id);

const vector = {
  schemaVersion: 1,
  source: { signedNote: 'c2spNote', checkpoint: 'c2spCheckpoint',
    formula: 'SHA-256(key name || 0x0A || signature type || public key)[:4]' },
  keys: { vector: sourcePath, sha256: createHash('sha256').update(sourceBytes).digest('hex') },
  name,
  mlDsa44: { signatureTypeHex: '06', rawPublicKeyBytes: 1312, spkiBytes: spki['ml-dsa-44'].length,
    rawPublicKeySha256: createHash('sha256').update(raw['ml-dsa-44']).digest('hex'),
    keyIDHex: expectedKeyID['ml-dsa-44'].toString('hex') },
  mlDsa87: { signatureTypeHex: privateType, signatureTypeIdentifierAscii: Buffer.from(privateType.slice(2), 'hex').toString('ascii'),
    rawPublicKeyBytes: 2592, spkiBytes: spki['ml-dsa-87'].length,
    rawPublicKeySha256: createHash('sha256').update(raw['ml-dsa-87']).digest('hex'),
    keyIDHex: expectedKeyID['ml-dsa-87'].toString('hex'),
    experimentalKeyHintHex: hint.toString('hex'),
    verifierKey: mlDsa87C2spVerifierKey(name, key87) },
  cases,
};
writeFileSync(new URL('../vectors/c2sp-key-id.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('c2sp key ID vectors', vector.mlDsa44.keyIDHex, vector.mlDsa87.keyIDHex, cases.map(item => `${item.id}:${item.expected}`).join(' '));
