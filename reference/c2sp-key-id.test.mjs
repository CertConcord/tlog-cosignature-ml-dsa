import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { MLDSA87_PRIVATE_SIGNATURE_TYPE, mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87RawPublicKey, signedNoteKeyID } from './c2sp-key-id.mjs';
import { mlDsa87KeyID, selectMlDsa87Key } from './extension.mjs';

const read = path => readFileSync(new URL('../' + path, import.meta.url));
const vector = JSON.parse(read('vectors/c2sp-key-id.json'));
const sourceBytes = read(vector.keys.vector);
const source = JSON.parse(sourceBytes);
const spki = { 'ml-dsa-44': Buffer.from(source.mlDsa44.spkiHex, 'hex'), 'ml-dsa-87': Buffer.from(source.mlDsa87.spkiHex, 'hex') };
const keys = Object.fromEntries(Object.entries(spki).map(([algorithm, der]) => [algorithm, createPublicKey({ key: der, format: 'der', type: 'spki' })]));
const raw = Object.fromEntries(Object.entries(keys).map(([algorithm, key]) => [algorithm, key.export({ format: 'raw-public' })]));

test('c2sp key ID vectors use the frozen mixed parameter-set keys', () => {
  assert.equal(createHash('sha256').update(sourceBytes).digest('hex'), vector.keys.sha256);
  assert.equal(vector.name, source.name);
  assert.equal(raw['ml-dsa-44'].length, 1312);
  assert.equal(raw['ml-dsa-87'].length, 2592);
  assert.equal(createHash('sha256').update(raw['ml-dsa-44']).digest('hex'), vector.mlDsa44.rawPublicKeySha256);
  assert.equal(createHash('sha256').update(raw['ml-dsa-87']).digest('hex'), vector.mlDsa87.rawPublicKeySha256);
  assert.deepEqual(mlDsa87RawPublicKey(keys['ml-dsa-87']), raw['ml-dsa-87']);
});

test('the private 0xff type is the reserved marker followed by the profile identifier', () => {
  assert.equal(MLDSA87_PRIVATE_SIGNATURE_TYPE, vector.mlDsa87.signatureTypeHex);
  assert.equal(MLDSA87_PRIVATE_SIGNATURE_TYPE.slice(0, 2), 'ff');
  assert.equal(Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE.slice(2), 'hex').toString('ascii'), vector.mlDsa87.signatureTypeIdentifierAscii);
});

test('the C2SP formula reproduces the published ML-DSA-44 0x06 key ID and the ML-DSA-87 0xff key ID', () => {
  assert.equal(signedNoteKeyID(vector.name, Buffer.from([0x06]), raw['ml-dsa-44']).toString('hex'), vector.mlDsa44.keyIDHex);
  assert.equal(vector.mlDsa44.keyIDHex, source.mlDsa44.keyIDHex);
  assert.equal(mlDsa87C2spKeyID(vector.name, keys['ml-dsa-87']).toString('hex'), vector.mlDsa87.keyIDHex);
  assert.equal(mlDsa87C2spVerifierKey(vector.name, keys['ml-dsa-87']), vector.mlDsa87.verifierKey);
  // Names and hex key IDs contain no '+'; base64 material may.
  const [vkeyName, vkeyID, ...rest] = vector.mlDsa87.verifierKey.split('+');
  const material = rest.join('+');
  assert.equal(vkeyName, vector.name);
  assert.equal(vkeyID, vector.mlDsa87.keyIDHex);
  assert.deepEqual(Buffer.from(material, 'base64'), Buffer.concat([Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE, 'hex'), raw['ml-dsa-87']]));
});

test('each recorded derivation matches only when it uses the raw key, LF and the full type', () => {
  const expected = { 'ml-dsa-44': vector.mlDsa44.keyIDHex, 'ml-dsa-87': vector.mlDsa87.keyIDHex };
  assert.equal(vector.cases.length, 10);
  for (const item of vector.cases) {
    const derived = createHash('sha256').update(Buffer.concat([
      Buffer.from(vector.name, 'utf8'), Buffer.from(item.separatorHex, 'hex'), Buffer.from(item.typeHex, 'hex'),
      item.publicKeyEncoding === 'raw' ? raw[item.parameterSet] : spki[item.parameterSet],
    ])).digest().subarray(0, 4).toString('hex');
    assert.equal(derived, item.keyIDHex, item.id);
    assert.equal(derived === expected[item.parameterSet] ? 'VALID' : 'KEY_ID_MISMATCH', item.expected, item.id);
  }
  assert.deepEqual(vector.cases.filter(item => item.expected === 'VALID').map(item => item.id),
    ['c2sp-key-id-mldsa44-type-06-raw', 'c2sp-key-id-mldsa87-type-ff-raw']);
});

test('the experimental key hint and selection are unchanged', () => {
  const hint = mlDsa87KeyID(vector.name, keys['ml-dsa-87']);
  assert.equal(hint.toString('hex'), vector.mlDsa87.experimentalKeyHintHex);
  assert.equal(hint.toString('hex'), source.mlDsa87.keyHintHex);
  assert.notEqual(hint.toString('hex'), vector.mlDsa87.keyIDHex);
  const candidates = [{ name: vector.name, publicKey: keys['ml-dsa-44'] }, { name: vector.name, publicKey: keys['ml-dsa-87'] }];
  assert.deepEqual(selectMlDsa87Key(vector.name, hint, candidates).export({ format: 'der', type: 'spki' }), spki['ml-dsa-87']);
  assert.throws(() => selectMlDsa87Key(vector.name, Buffer.from(vector.mlDsa87.keyIDHex, 'hex'), candidates), { code: 'NOTE_KEY_UNKNOWN' });
});

test('the ML-DSA-87 key ID helpers reject other keys and invalid names', () => {
  assert.throws(() => mlDsa87C2spKeyID(vector.name, keys['ml-dsa-44']), { code: 'NOTE_KEY_SCHEME' });
  assert.throws(() => mlDsa87C2spKeyID(vector.name, generateKeyPairSync('ed25519').publicKey), { code: 'NOTE_KEY_SCHEME' });
  assert.throws(() => mlDsa87C2spKeyID(vector.name, spki['ml-dsa-87']), { code: 'NOTE_KEY_SCHEME' });
  for (const name of ['', 'witness example', 'witness+example', 'a'.repeat(256)])
    assert.throws(() => mlDsa87C2spKeyID(name, keys['ml-dsa-87']), { code: 'SUBTREE_NAME' });
  const { privateKey } = generateKeyPairSync('ml-dsa-87');
  assert.deepEqual(mlDsa87C2spKeyID('witness.example/private', privateKey),
    mlDsa87C2spKeyID('witness.example/private', createPublicKey(privateKey)));
});
