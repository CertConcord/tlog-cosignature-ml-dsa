// Freeze checkpoints whose ML-DSA-87 log line differs in one point from a valid one. Each
// signature is correct for the bytes that its line names. The private key is not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, signedNoteKeyID } from '../reference/c2sp-key-id.mjs';
import { linesOf, messageOf, noteOf, outcomeOf } from '../reference/tlog-policy-mldsa87-log-fixtures.mjs';

const origin = 'log.example/mldsa87', at = 1700000100, rootHex = 'a5'.repeat(32), size = '4';
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87'), spki = publicKey.export({ format: 'der', type: 'spki' });
const type = Buffer.concat([Buffer.from([0xff]), Buffer.from('certconcord/tlog-ml-dsa-87/v1')]);
const vector = {
  schemaVersion: 1,
  scope: 'ML-DSA-87 log lines that verifyCheckpointPolicy refuses, each with one difference from a valid line',
  source: { policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote' },
  at, maxFutureSkew: 30, origin, size, rootHex, spkiHex: spki.toString('hex'), vkey: mlDsa87C2spVerifierKey(origin, publicKey),
  keyIDs: { log: mlDsa87C2spKeyID(origin, publicKey).toString('hex'), spki: signedNoteKeyID(origin, type, spki).toString('hex') },
  cases: [],
};
// `signed` has the values in the signed bytes that differ from the checkpoint.
function add(id, expected, { signed = {}, keyID = 'log', timestamp = String(at) } = {}) {
  const line = { keyID, timestamp, signed };
  const signature = sign(null, messageOf(vector, line), { key: privateKey, context: Buffer.from(signed.contextHex ?? '', 'hex') });
  const item = { id: 'tlog-policy-mldsa87-log-' + id, line: { ...line, signature: signature.toString('base64') } };
  const outcome = outcomeOf(vector, item);
  assert.equal(outcome.expected, expected, id);
  assert.equal(linesOf(vector, item).length, 1);
  vector.cases.push({ ...item, ...outcome });
  return noteOf(vector, item);
}
const bad = 'TLOG_POLICY_LOG_SIGNATURE';
add('valid', 'VALID');
add('time-at-the-limit', 'VALID', { timestamp: String(at + 30) });
add('context-of-one-byte', bad, { signed: { contextHex: '00' } });
add('signs-the-note-text', bad, { signed: { noteText: true } });
add('other-cosigner-name', bad, { signed: { name: 'witness.example/mldsa87' } });
add('other-origin', bad, { signed: { origin: 'log.example/other' } });
add('start-is-one', bad, { signed: { start: '1' } });
add('timestamp-with-the-high-bit', bad, { timestamp: String(1n << 63n) });
// This line has the ID of no listed key, so it is ignored.
add('key-id-over-spki', 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED', { keyID: 'spki' });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-policy-mldsa87-log.json', import.meta.url), text);
console.log('tlog-policy-mldsa87-log vectors', vector.cases.length, text.length);
