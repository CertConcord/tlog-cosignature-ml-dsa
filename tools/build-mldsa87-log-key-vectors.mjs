// Freeze add-checkpoint requests whose log signature is the log's own timestamped
// ML-DSA-87 checkpoint cosignature, identified by the C2SP 0xff key ID.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { processAddCheckpoint } from '../reference/add-checkpoint.mjs';
import { MLDSA87_PRIVATE_SIGNATURE_TYPE, signedNoteKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const origin = 'log.example/mldsa87';
const witnessName = 'witness.example/mldsa87';
const leaf = Buffer.from('certconcord-mldsa87-log-key-leaf-v1', 'ascii');
const root = createHash('sha256').update(Buffer.concat([Buffer.from([0]), leaf])).digest();
const size = 1n;
const logTime = 1700000000n;
const at = 1700000100;

const log = generateKeyPairSync('ml-dsa-87');
const witness = generateKeyPairSync('ml-dsa-87');
const ed = generateKeyPairSync('ed25519');
const k44 = generateKeyPairSync('ml-dsa-44');
const spki = key => key.export({ format: 'der', type: 'spki' });
const raw = key => key.export({ format: 'raw-public' });
const privateType = Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE, 'hex');
const logKeyID = signedNoteKeyID(origin, privateType, raw(log.publicKey));
const edKeyID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([0x01]), raw(ed.publicKey)])).digest().subarray(0, 4);

const stamp = value => { const b = Buffer.alloc(8); b.writeBigUInt64BE(value); return b; };
const body = (extensions = []) => `${origin}\n${size}\n${root.toString('base64')}\n${extensions.map(line => line + '\n').join('')}`;
const mlSign = (privateKey, name, timestamp) => sign(null, subtreeInput({ name, origin, start: 0n, end: size, root, timestamp }),
  { key: privateKey, context: Buffer.alloc(0) });
const line = (name, payload) => `— ${name} ${payload.toString('base64')}\n`;
const mlLine = ({ keyID = logKeyID, timestamp = logTime, name = origin, signer = log.privateKey, signature } = {}) =>
  line(name, Buffer.concat([keyID, stamp(timestamp), signature ?? mlSign(signer, name, timestamp)]));
const edLine = text => line(origin, Buffer.concat([edKeyID, sign(null, Buffer.from(text, 'utf8'), ed.privateKey)]));
const request = (text, lines) => `old 0\n\n${text}\n${lines.join('')}`;

const plain = body();
const extended = body(['certconcord.example/extension value']);
const goodMl = mlLine();
const damaged = Buffer.from(goodMl.slice(goodMl.lastIndexOf(' ') + 1, -1), 'base64');
damaged[damaged.length - 1] ^= 1;
const sig44 = sign(null, subtreeInput({ name: origin, origin, start: 0n, end: size, root, timestamp: logTime }), { key: k44.privateKey, context: Buffer.alloc(0) });
assert.equal(sig44.length, 2420);
const witnessHint = mlDsa87KeyID(witnessName, witness.publicKey);
const fixedMl = Buffer.from(goodMl.slice(goodMl.lastIndexOf(' ') + 1, -1), 'base64').subarray(12);

const keyIDs = {
  c2sp: logKeyID,
  spki: signedNoteKeyID(origin, privateType, spki(log.publicKey)),
  legacyHint: mlDsa87KeyID(origin, log.publicKey),
  markerFe: signedNoteKeyID(origin, Buffer.concat([Buffer.from([0xfe]), privateType.subarray(1)]), raw(log.publicKey)),
};
const definitions = [
  ['log-mldsa87-only', request(plain, [goodMl]), ['mldsa87'], 'HTTP_200'],
  ['log-ed25519-then-mldsa87', request(plain, [edLine(plain), goodMl]), ['ed25519', 'mldsa87'], 'HTTP_200'],
  ['log-mldsa87-then-ed25519', request(plain, [goodMl, edLine(plain)]), ['mldsa87', 'ed25519'], 'HTTP_200'],
  ['log-mldsa87-bad-signature', request(plain, [line(origin, damaged)]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-key-id-from-spki', request(plain, [mlLine({ keyID: keyIDs.spki, signature: fixedMl })]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-key-id-from-legacy-hint', request(plain, [mlLine({ keyID: keyIDs.legacyHint, signature: fixedMl })]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-key-id-marker-fe', request(plain, [mlLine({ keyID: keyIDs.markerFe, signature: fixedMl })]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-with-extension-line', request(extended, [mlLine()]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-with-extension-and-ed25519', request(extended, [mlLine(), edLine(extended)]), ['mldsa87', 'ed25519'], 'HTTP_200'],
  ['log-mldsa87-timestamp-zero', request(plain, [mlLine({ timestamp: 0n })]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-timestamp-future', request(plain, [mlLine({ timestamp: BigInt(at) + 31n })]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-timestamp-at-skew-limit', request(plain, [mlLine({ timestamp: BigInt(at) + 30n })]), ['mldsa87'], 'HTTP_200'],
  ['log-mldsa87-other-name', request(plain, [mlLine({ name: 'log.example/other',
    keyID: signedNoteKeyID('log.example/other', privateType, raw(log.publicKey)) })]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa44-signature-under-mldsa87-key-id', request(plain, [line(origin, Buffer.concat([logKeyID, stamp(logTime), sig44]))]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa87-signature-one-byte-short', request(plain, [line(origin, Buffer.concat([logKeyID, stamp(logTime), fixedMl.subarray(0, 4626)]))]), ['mldsa87'], 'HTTP_403'],
  ['log-mldsa44-key-admitted', request(plain, [goodMl]), ['mldsa44'], 'HTTP_403'],
  ['log-witness-key-admitted-as-log-key', request(plain, [goodMl]), ['mldsa87', 'witnessAsLog'], 'ADD_CHECKPOINT_POLICY'],
  ['log-witness-cosignature-not-log-signature', request(plain, [line(witnessName, Buffer.concat([witnessHint, stamp(logTime), mlSign(witness.privateKey, witnessName, logTime)]))]), ['mldsa87'], 'HTTP_403'],
  ['log-witness-cosignature-beside-log-signature', request(plain, [line(witnessName, Buffer.concat([witnessHint, stamp(logTime), mlSign(witness.privateKey, witnessName, logTime)])), goodMl]), ['mldsa87'], 'HTTP_200'],
];

const keyEntry = {
  mldsa87: () => ({ name: origin, publicKey: log.publicKey }),
  ed25519: () => ({ name: origin, publicKey: ed.publicKey }),
  mldsa44: () => ({ name: origin, publicKey: k44.publicKey }),
  witnessAsLog: () => ({ name: witnessName, publicKey: witness.publicKey }),
};
const cases = definitions.map(([id, wire, keys, expected]) => {
  let signerCalls = 0;
  const settings = { name: witnessName, publicKey: witness.publicKey, at,
    logKeys: value => value === origin ? keys.map(label => keyEntry[label]()) : null,
    latest: () => ({ size: 0n, timestamp: 0n }),
    sign: input => { signerCalls++; return sign(null, input, { key: witness.privateKey, context: Buffer.alloc(0) }); } };
  let actual, result;
  try { result = processAddCheckpoint(wire, settings); actual = `HTTP_${result.status}`; }
  catch (error) { actual = error.code; }
  assert.equal(actual, expected, id);
  assert.equal(signerCalls, expected === 'HTTP_200' ? 1 : 0, id);
  const item = { id, requestUtf8Hex: Buffer.from(wire, 'utf8').toString('hex'), requestBytes: Buffer.byteLength(wire), logKeys: keys, expected };
  if (result?.status === 200) {
    item.responseUtf8Hex = Buffer.from(result.body, 'utf8').toString('hex');
    item.monitorNoteUtf8Hex = Buffer.from(result.record.monitorNote, 'utf8').toString('hex');
  }
  return item;
});

const vector = {
  schemaVersion: 1,
  source: { checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote' },
  origin, witnessName, leafAscii: leaf.toString('ascii'), rootHex: root.toString('hex'), size: Number(size),
  logTimestamp: Number(logTime), at, maxFutureSkew: 30,
  keys: {
    mldsa87: { spkiHex: spki(log.publicKey).toString('hex'), keyIDHex: logKeyID.toString('hex'),
      wrongKeyIDs: Object.fromEntries(Object.entries(keyIDs).filter(([k]) => k !== 'c2sp').map(([k, v]) => [k, v.toString('hex')])) },
    ed25519: { spkiHex: spki(ed.publicKey).toString('hex'), keyIDHex: edKeyID.toString('hex') },
    mldsa44: { spkiHex: spki(k44.publicKey).toString('hex') },
    witness: { spkiHex: spki(witness.publicKey).toString('hex'), keyHintHex: witnessHint.toString('hex') },
  },
  signatureTypeHex: MLDSA87_PRIVATE_SIGNATURE_TYPE,
  cases,
};
writeFileSync(new URL('../vectors/mldsa87-log-key.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('mldsa87 log key vectors', sha(JSON.stringify(vector)), cases.map(item => `${item.id}:${item.expected}`).join(' '));
