// Freeze ML-DSA log signature lines on checkpoints with and without an extension line.
// Usage: node tools/build-extension-log-line-vectors.mjs
// The Ed25519 log lines reuse the two signatures of vectors/checkpoint-extensions.json;
// no Ed25519 signature is produced here. ML-DSA-44 signatures stand for an external log.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceBytes = readFileSync(new URL('../vectors/checkpoint-extensions.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const origin = source.log.origin, witnessName = 'witness.example/extension-log-line';
const at = 1700000000, maxFutureSkew = 30, root = Buffer.from(source.rootHex, 'hex');
const spki = key => createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('hex');
const logs = { mldsa44: generateKeyPairSync('ml-dsa-44').privateKey, mldsa87: generateKeyPairSync('ml-dsa-87').privateKey };
const witness = generateKeyPairSync('ml-dsa-87').privateKey;
const encode = (name, parts) => `\u2014 ${name} ${Buffer.concat(parts).toString('base64')}\n`;
const stamp = time => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(time)); return bytes; };
const cosign = (key, name, time) => sign(null, subtreeInput({ name, origin, start: 0n, end: 1n, root, timestamp: BigInt(time) }), key);

const bodies = {}, lines = {};
for (const [extension, id] of [['none', 'extension-none'], ['one', 'extension-one']]) {
  const item = source.cases.find(value => value.id === id);
  bodies[extension] = `${origin}\n1\n${root.toString('base64')}\n${item.extensions.map(line => line + '\n').join('')}`;
  lines[`ed25519-${extension}`] = encode(origin, [Buffer.from(source.log.keyIDHex, 'hex'), Buffer.from(item.logSignatureHex, 'hex')]);
}
for (const [label, key] of Object.entries(logs)) {
  const id = (label === 'mldsa44' ? mlDsa44C2spKeyID : mlDsa87C2spKeyID)(origin, createPublicKey(key));
  const valid = cosign(key, origin, at), flipped = Buffer.from(valid);
  flipped[flipped.length >> 1] ^= 1;
  lines[`${label}-valid`] = encode(origin, [id, stamp(at), valid]);
  lines[`${label}-bit-flip`] = encode(origin, [id, stamp(at), flipped]);
  lines[`${label}-one-byte-short`] = encode(origin, [id, stamp(at), valid.subarray(0, -1)]);
  lines[`${label}-timestamp-zero`] = encode(origin, [id, stamp(0), cosign(key, origin, 0)]);
  lines[`${label}-timestamp-future`] = encode(origin, [id, stamp(at + maxFutureSkew + 1), cosign(key, origin, at + maxFutureSkew + 1)]);
}
lines.witness = encode(witnessName, [mlDsa87KeyID(witnessName, createPublicKey(witness)), stamp(at), cosign(witness, witnessName, at)]);

const cases = [];
for (const label of Object.keys(logs)) for (const extension of ['none', 'one']) for (const ed25519 of [true, false])
  for (const variant of ['valid', 'bit-flip', 'one-byte-short', 'timestamp-zero', 'timestamp-future'])
    for (const entry of ['processAddCheckpoint', 'processAddCheckpointBytes', 'getMonitorCheckpoint']) {
      const id = (ed, kind) => `extension-log-line-${label}-${extension}-${ed ? 'with-ed25519' : 'alone'}-${kind}-${entry}`;
      const monitor = entry === 'getMonitorCheckpoint';
      // A valid ML-DSA line counts only without extension lines; an invalid one rejects the whole note.
      const accepted = variant === 'valid' && (ed25519 || extension === 'none');
      const signatures = (ed25519 ? [`ed25519-${extension}`] : []).concat(`${label}-${variant}`, monitor ? ['witness'] : []);
      const wire = (monitor ? '' : 'old 0\n\n') + bodies[extension] + '\n' + signatures.map(line => lines[line]).join('');
      const retained = (ed25519 ? lines[`ed25519-${extension}`] : '') + (extension === 'none' ? lines[`${label}-valid`] : '');
      cases.push({ id: id(ed25519, variant), entry, extension, lines: signatures, logKeys: ed25519 ? ['ed25519', label] : [label],
        wireBytes: Buffer.byteLength(wire), wireSha256: sha(Buffer.from(wire, 'utf8')),
        expected: accepted ? (monitor ? 'VALID' : 'HTTP_200') : monitor ? 'MONITOR_LOG_SIGNATURE' : 'HTTP_403',
        signerCalls: accepted && !monitor ? 1 : 0,
        ...(accepted && !monitor ? { monitorNoteSha256: sha(Buffer.from(`${bodies[extension]}\n${retained}${lines.witness}`, 'utf8')) } : {}),
        ...(accepted ? {} : { control: id(ed25519 || extension === 'one', 'valid') }) });
    }
assert.equal(cases.length, 120);
const vector = { schemaVersion: 1, wireProfile: source.wireProfile, sourceVector: 'vectors/checkpoint-extensions.json', sourceSha256: sha(sourceBytes),
  origin, witnessName, size: 1, rootHex: root.toString('hex'), at, maxFutureSkew,
  keys: { ed25519: source.log.spkiHex, mldsa44: spki(logs.mldsa44), mldsa87: spki(logs.mldsa87), witness: spki(witness) },
  bodies, lines, cases };
writeFileSync(new URL('../vectors/extension-log-line.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log(`${cases.length} cases`);
