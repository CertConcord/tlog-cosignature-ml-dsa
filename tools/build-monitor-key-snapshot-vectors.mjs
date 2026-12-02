import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, verifyCosignature } from '../reference/extension.mjs';
import { parseCheckpointEnvelope } from '../reference/transport.mjs';

const source = JSON.parse(readFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url)));
const exchange = source.exchanges.at(-1);
const note = Buffer.from(exchange.monitorNoteUtf8Hex, 'hex');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const correctSpki = source.log.ed25519SpkiHex;
const wrongSpki = '302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const correct = createPublicKey({ key: Buffer.from(correctSpki, 'hex'), format: 'der', type: 'spki' });
const wrong = createPublicKey({ key: Buffer.from(wrongSpki, 'hex'), format: 'der', type: 'spki' });
const witness = createPublicKey({ key: Buffer.from(source.witness.spkiHex, 'hex'), format: 'der', type: 'spki' });
const checkpoint = parseCheckpointEnvelope(note.toString('utf8'));
const signedLog = checkpoint.signatures[0];
const signedWitness = checkpoint.signatures[1];
assert.equal(sha(note), exchange.monitorNoteSha256);
assert.equal(verify(null, Buffer.from(checkpoint.body), correct, signedLog.signature), true);
assert.equal(verify(null, Buffer.from(checkpoint.body), wrong, signedLog.signature), false);
assert.deepEqual(signedWitness.keyID, mlDsa87KeyID(source.witness.name, witness));
assert.equal(verifyCosignature({ name: source.witness.name, origin: checkpoint.origin, start: 0n,
  end: checkpoint.size, root: checkpoint.root, timestamp: BigInt(exchange.at) },
  signedWitness.signature.subarray(8), witness), true);
const cases = [
  { id: 'monitor-key-correct-then-wrong', initial: ['correct'], after: ['wrong'], expected: 'VALID', requests: 1 },
  { id: 'monitor-key-wrong-then-correct', initial: ['wrong'], after: ['correct'], expected: 'MONITOR_LOG_SIGNATURE', requests: 1 },
  { id: 'monitor-key-correct-then-empty', initial: ['correct'], after: [], expected: 'VALID', requests: 1 },
  { id: 'monitor-key-wrong-then-empty', initial: ['wrong'], after: [], expected: 'MONITOR_LOG_SIGNATURE', requests: 1 },
  { id: 'monitor-key-multiple-admitted', initial: ['wrong', 'correct'], after: ['wrong'], expected: 'VALID', requests: 1 },
  { id: 'monitor-key-duplicate-admitted', initial: ['correct', 'correct'], after: ['wrong'], expected: 'VALID', requests: 1 },
  { id: 'monitor-key-correct-entry-replaced', initial: ['correct'], after: ['wrong'], mutation: 'entry', expected: 'VALID', requests: 1 },
  { id: 'monitor-key-wrong-entry-replaced', initial: ['wrong'], after: ['correct'], mutation: 'entry', expected: 'MONITOR_LOG_SIGNATURE', requests: 1 },
  { id: 'monitor-key-valid-404', initial: ['correct'], after: ['wrong'], expected: 'HTTP_404', requests: 1 },
  { id: 'monitor-key-empty-policy', initial: [], after: [], expected: 'MONITOR_POLICY', requests: 0 },
  { id: 'monitor-key-invalid-material', initial: ['invalid'], after: [], expected: 'MONITOR_POLICY', requests: 0 },
  { id: 'monitor-key-revoked-list', initial: ['revoked'], after: [], expected: 'MONITOR_POLICY', requests: 0 },
];
const vector = { source: { path: 'vectors/monitor-checkpoint.json', sha256: sha(readFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url))) },
  origin: source.log.origin, witness: { name: source.witness.name, spkiHex: source.witness.spkiHex, at: exchange.at },
  correctLogSpkiHex: correctSpki, wrongLogSpkiHex: wrongSpki, logKeyIDHex: signedLog.keyID.toString('hex'),
  noteUtf8Hex: note.toString('hex'), noteBytes: note.length, noteSha256: sha(note), cases };
writeFileSync(new URL('../vectors/monitor-key-snapshot.json', import.meta.url), `${JSON.stringify(vector, null, 2)}\n`);
