// Freeze the forms of a key that mlDsa87KeyID accepts and refuses. The key is the published test
// key of vectors/subtree-live-sign.json; the certificate is signed with it and has no other use.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID } from '../reference/extension.mjs';

const sources = ['vectors/subtree-live-sign.json', 'vectors/http-key-snapshot.json'].map(path => {
  const bytes = readFileSync(new URL('../' + path, import.meta.url));
  return { path, sha256: createHash('sha256').update(bytes).digest('hex'), value: JSON.parse(bytes) };
});
const [live, http] = sources.map(({ value }) => value);
const privateKey = createPrivateKey({ key: Buffer.from(live.witness.pkcs8Hex, 'hex'), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey), name = live.witness.name, passphrase = 'key-forms';
const spki = publicKey.export({ format: 'der', type: 'spki' }), raw = spki.subarray(-2592);

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts), n = body.length;
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), body]);
};
const hex = text => Buffer.from(text, 'hex');
const mlDsa87 = hex('0609608648016503040313');
const algorithm = der(0x30, mlDsa87), validity = der(0x30, der(0x17, Buffer.from('261225000000Z')), der(0x17, Buffer.from('271225000000Z')));
const commonName = der(0x30, der(0x31, der(0x30, hex('0603550403'), der(0x0c, Buffer.from('key-forms')))));
const basicConstraints = der(0xa3, der(0x30, der(0x30, hex('0603551d13'), hex('0101ff'), der(0x04, der(0x30, hex('0101ff'))))));
const body = der(0x30, der(0xa0, hex('020102')), hex('020101'), algorithm, commonName, validity, commonName, spki, basicConstraints);
const certificate = der(0x30, body, algorithm, der(0x03, Buffer.from([0]), sign(null, body, privateKey)));
const parsed = new X509Certificate(certificate);
assert(parsed.ca && parsed.verify(publicKey) && parsed.publicKey.equals(publicKey));

const pem = (label, bytes) => `-----BEGIN ${label}-----\n${bytes.toString('base64').replace(/.{64}(?=.)/g, '$&\n')}\n-----END ${label}-----\n`;
const spkiPem = publicKey.export({ format: 'pem', type: 'spki' }), certificatePem = pem('CERTIFICATE', certificate);
assert.equal(pem('PUBLIC KEY', spki), spkiPem);
const samples = {
  spki, raw, oneByteMore: Buffer.concat([spki, Buffer.from([0])]), twoKeys: Buffer.concat([spki, spki]), oneByteLess: spki.subarray(0, -1),
  nullParameters: der(0x30, der(0x30, mlDsa87, hex('0500')), der(0x03, Buffer.from([0]), raw)),
  unusedBits1: der(0x30, algorithm, der(0x03, Buffer.from([1]), raw)),
  mlDsa44: hex(http.witness.legacy44SpkiHex), certificate, secret: Buffer.alloc(32), spkiPem: Buffer.from(spkiPem), otherSpkiPem: Buffer.from(pem('PUBLIC KEY', hex(http.witness.otherSpkiHex))),
  spkiHexText: Buffer.from(spki.toString('hex')), certificatePem: Buffer.from(certificatePem),
  spkiThenCertificatePem: Buffer.from(spkiPem + certificatePem), certificateThenSpkiPem: Buffer.from(certificatePem + spkiPem),
  pkcs8: privateKey.export({ format: 'der', type: 'pkcs8' }), pkcs8Pem: Buffer.from(privateKey.export({ format: 'pem', type: 'pkcs8' })),
  encryptedPem: Buffer.from(privateKey.export({ format: 'pem', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase })),
  jwkPublic: Buffer.from(JSON.stringify(publicKey.export({ format: 'jwk' }))), jwkPrivate: Buffer.from(JSON.stringify(privateKey.export({ format: 'jwk' }))),
};

const cases = [];
const add = (id, expected, item) => cases.push({ id: 'key-forms-' + id, call: 'mlDsa87KeyID', ...item, expected });
const value = (as, sample) => ({ value: { as, ...sample && { sample } } });
const config = (as, sample, format, type, more = {}) => ({ fields: {
  ...as && { key: { as, ...sample && { sample } } }, ...format && { format: { text: format } }, ...type && { type: { text: type } }, ...more } });
const spkiConfig = (as = 'Buffer', sample = 'spki', format = 'der', type = 'spki', more = {}) => config(as, sample, format, type, more);
const refused = 'NOTE_KEY_SCHEME';

add('keyobject-public', 'VALID', value('KeyObject public'));
add('keyobject-private', 'VALID', value('KeyObject private'));
add('keyobject-symmetric', refused, value('KeyObject secret', 'secret'));
add('config-keyobject-public', refused, config('KeyObject public'));
add('config-keyobject-private', refused, config('KeyObject private'));
add('der', 'VALID', spkiConfig());
add('der-uint8array', 'VALID', spkiConfig('Uint8Array'));
add('der-view-inside-a-larger-buffer', 'VALID', spkiConfig('Uint8Array view'));
add('der-inherited-fields', refused, { ...spkiConfig(), object: 'inherited' });
add('der-further-fields', refused, spkiConfig('Buffer', 'spki', 'der', 'spki', { passphrase: { text: 'x' }, encoding: { text: 'hex' } }));
const four = spkiConfig('Buffer', 'spki', 'der', 'spki', { passphrase: { text: 'x' } });
add('der-one-member-more', refused, four);
add('der-symbol-member-more', refused, { ...spkiConfig(), symbol: 'x' });
add('der-hidden-member-more', refused, { ...four, hidden: 'passphrase' });
add('der-type-on-the-prototype', refused, { ...four, inherited: 'type' });
add('der-hidden-key', 'VALID', { ...spkiConfig(), hidden: 'key' });
add('der-without-prototype', 'VALID', { ...spkiConfig(), object: 'no prototype' });
for (const [id, sample] of [['one-byte-more', 'oneByteMore'], ['two-keys', 'twoKeys'], ['one-byte-less', 'oneByteLess'], ['null-parameters', 'nullParameters'],
  ['unused-bits-1', 'unusedBits1'], ['ml-dsa-44', 'mlDsa44'], ['certificate', 'certificate'], ['raw-key', 'raw']]) add('der-' + id, refused, spkiConfig('Buffer', sample));
for (const [id, as] of [['arraybuffer', 'ArrayBuffer'], ['dataview', 'DataView'], ['int8array', 'Int8Array'], ['uint8clampedarray', 'Uint8ClampedArray'], ['array-of-numbers', 'array'], ['proxy-of-the-bytes', 'proxy']]) add('der-' + id, refused, spkiConfig(as));
add('der-hex-text', refused, spkiConfig('string', 'spkiHexText'));
add('der-proxy-of-the-object', refused, { ...spkiConfig(), object: 'proxy' });
add('der-no-format', refused, config('Buffer', 'spki', undefined, 'spki'));
add('der-format-pem', refused, spkiConfig('Buffer', 'spki', 'pem'));
add('der-format-capitals', refused, spkiConfig('Buffer', 'spki', 'DER'));
add('der-no-type', refused, config('Buffer', 'spki', 'der'));
add('der-type-pkcs8', refused, spkiConfig('Buffer', 'spki', 'der', 'pkcs8'));
add('der-type-pkcs1', refused, spkiConfig('Buffer', 'spki', 'der', 'pkcs1'));
add('bare-der', refused, value('Buffer', 'spki'));
add('bare-raw-key', refused, value('Buffer', 'raw'));
add('raw-public', refused, config('Buffer', 'raw', 'raw-public', undefined, { asymmetricKeyType: { text: 'ml-dsa-87' } }));
add('jwk-public', refused, config('JSON', 'jwkPublic', 'jwk'));
add('jwk-private', refused, config('JSON', 'jwkPrivate', 'jwk'));
add('bare-jwk', refused, value('JSON', 'jwkPublic'));
add('spki-pem', refused, value('string', 'spkiPem'));
add('spki-pem-buffer', refused, value('Buffer', 'spkiPem'));
add('spki-pem-config', refused, config('string', 'spkiPem'));
add('spki-pem-config-format', refused, config('string', 'spkiPem', 'pem'));
add('pkcs8-pem', refused, value('string', 'pkcs8Pem'));
add('pkcs8-pem-config', refused, config('string', 'pkcs8Pem'));
add('pkcs8-der', refused, spkiConfig('Buffer', 'pkcs8', 'der', 'pkcs8'));
add('encrypted-pem', refused, value('string', 'encryptedPem'));
add('encrypted-pem-with-passphrase', refused, config('string', 'encryptedPem', undefined, undefined, { passphrase: { text: passphrase } }));
add('certificate-pem', refused, value('string', 'certificatePem'));
add('certificate-pem-config', refused, config('string', 'certificatePem'));
add('spki-pem-then-certificate-pem', refused, value('string', 'spkiThenCertificatePem'));
add('certificate-pem-then-spki-pem', refused, value('string', 'certificateThenSpkiPem'));
add('x509certificate-object', refused, value('X509Certificate', 'certificate'));
for (const as of ['null', 'undefined', 'number']) add(as, refused, value(as));
add('empty-object', refused, { fields: {} });
for (const getter of ['key', 'format', 'type']) add('getter-' + getter, refused, { ...spkiConfig(), getter, reads: 0 });
add('getter-that-throws', refused, { ...spkiConfig(), getter: 'key', throws: true, reads: 0 });
add('name-first-certificate-pem', 'SUBTREE_NAME', { name: '', ...value('string', 'certificatePem') });
add('name-first-der', 'SUBTREE_NAME', { name: '', ...spkiConfig() });
add('post-certificate-pem', refused, { call: 'postAddCheckpoint', ...value('string', 'certificatePem'), posts: 0 });
add('post-pkcs8-pem', refused, { call: 'postAddCheckpoint', ...value('string', 'pkcs8Pem'), posts: 0 });
// The line of the checkpoint carries the key ID of another key, but the form is refused first.
for (const [id, call] of [['checkpoint', 'verifySubtreeCheckpoint'], ['request', 'verifySubtreeRequest']])
  add(`verify-${id}-other-key-pem`, refused, { call, ...value('string', 'otherSpkiPem') });

const vector = {
  schemaVersion: 1, profile: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
  scope: 'The forms of a key that mlDsa87KeyID accepts: a KeyObject, or an object with exactly the own members key, format and type for one DER SPKI',
  sources: sources.map(({ path, sha256 }) => ({ path, sha256 })),
  name, hintHex: mlDsa87KeyID(name, publicKey).toString('hex'), passphrase,
  samples: Object.fromEntries(Object.entries(samples).map(([label, bytes]) => [label, { bytes: bytes.length, hex: bytes.toString('hex') }])),
  cases,
};
const used = new Set(cases.flatMap(item => [item.value, ...Object.values(item.fields ?? {})]).map(field => field?.sample));
for (const label of Object.keys(samples)) if (!used.has(label)) throw new Error('unused sample ' + label);
const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/key-forms.json', import.meta.url), text);
console.log('key-forms vectors', cases.length, createHash('sha256').update(text).digest('hex'), text.length);
