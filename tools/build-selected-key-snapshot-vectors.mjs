import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sourceBytes = readFileSync(new URL('../vectors/key-discovery.json', import.meta.url));
const signatureBytes = readFileSync(new URL('../vectors/prefix.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const signed = JSON.parse(signatureBytes);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const cases = [
  { id: 'selected-key-single', scenario: 'single-primary', expected: 'VALID' },
  { id: 'selected-key-later-getter-mutation', scenario: 'later-unrelated-name-mutates-primary-prototype', expected: 'VALID' },
  { id: 'selected-key-post-return-mutation', scenario: 'caller-mutates-primary-prototype-after-return', expected: 'VALID' },
  { id: 'selected-key-duplicate-object', scenario: 'same-primary-object-twice', expected: 'NOTE_KEY_AMBIGUOUS' },
  { id: 'selected-key-duplicate-spki', scenario: 'separate-primary-objects-with-identical-spki', expected: 'NOTE_KEY_AMBIGUOUS' },
  { id: 'selected-key-legacy44-only', scenario: 'ml-dsa-44-only', expected: 'NOTE_KEY_UNKNOWN' },
  { id: 'selected-key-wrong-hint', scenario: 'primary-with-second-hint', expected: 'NOTE_KEY_UNKNOWN' },
  { id: 'selected-key-65-candidates', scenario: 'primary-plus-64-unrelated', expected: 'NOTE_KEY_CANDIDATES' },
];
const vector = {
  schemaVersion: 1,
  profile: source.profile,
  sources: [
    { path: 'vectors/key-discovery.json', sha256: sha256(sourceBytes) },
    { path: 'vectors/prefix.json', sha256: sha256(signatureBytes) },
  ],
  nameUtf8Hex: Buffer.from(source.name, 'utf8').toString('hex'),
  hintHex: source.keyHint,
  secondHintHex: createHash('sha256').update(Buffer.concat([
    Buffer.from('certconcord/tlog-ml-dsa-87/v1\n'), Buffer.from(source.name + '\n'), Buffer.from(source.keys.second, 'hex'),
  ])).digest('hex').slice(0, 8),
  selectedSpkiHex: source.keys.primary,
  selectedSpkiSha256: sha256(Buffer.from(source.keys.primary, 'hex')),
  legacy44SpkiSha256: sha256(Buffer.from(source.keys.legacy44, 'hex')),
  signedInputHex: signed.input,
  signatureHex: signed.signature,
  signatureSha256: sha256(Buffer.from(signed.signature, 'hex')),
  cases,
};
writeFileSync(new URL('../vectors/selected-key-snapshot.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n', 'utf8');
