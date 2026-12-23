// Freeze how each entry point treats the two ML-DSA-87 identifiers of one key: the
// C2SP key ID of a log line and the experimental key hint of a witness line.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { subtreeInput } from '../reference/extension.mjs';
import { identifiers, runCase } from '../reference/role-identifiers-fixtures.mjs';
import { tlogLeafHash } from '../reference/tlog-proof.mjs';

const names = { k: 'party.example/k', l: 'log.example/l', w: 'witness.example/w' };
const recordAscii = 'certconcord-role-identifiers-record-v1';
const root = tlogLeafHash(Buffer.from(recordAscii, 'ascii'));
const time = 1700000000, at = 1700000100;
const keys = Object.fromEntries(Object.keys(names).map(id => [id, generateKeyPairSync('ml-dsa-87')]));
const signature = (signer, log, timestamp) => ({ signer, log, timestamp,
  base64: sign(null, subtreeInput({ name: names[signer], origin: names[log], start: 0n, end: 1n, root, timestamp: BigInt(timestamp) }),
    { key: keys[signer].privateKey, context: Buffer.alloc(0) }).toString('base64') });

const vector = {
  schemaVersion: 1,
  scope: 'One ML-DSA-87 key as a log or as a witness, under the identifier of that role and of the other role',
  source: { checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote', witness: 'c2spWitness', policy: 'c2spPolicy', proof: 'c2spProof' },
  recordAscii, rootHex: root.toString('hex'), size: 1, at, maxFutureSkew: 30,
  parties: Object.fromEntries(Object.entries(keys).map(([id, { publicKey }]) => [id, { name: names[id],
    spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex'),
    keyIDHex: identifiers['key-id'](names[id], publicKey).toString('hex'), keyHintHex: identifiers.hint(names[id], publicKey).toString('hex') }])),
  // k signs the checkpoint of its own log and, as a witness, that of log l.
  signatures: {
    'k-log': signature('k', 'k', time), 'w-witness': signature('w', 'k', time),
    'l-log': signature('l', 'l', time), 'k-witness': signature('k', 'l', time), 'k-subtree': signature('k', 'l', 0),
    'w-reply-k': signature('w', 'k', at), 'w-reply-l': signature('w', 'l', at),
  },
  cases: [],
};
const add = async (id, item, expected) => {
  const definition = { id: 'role-id-' + id, ...item };
  const outcome = await runCase(vector, definition);
  assert.equal(outcome.expected, expected, id);
  assert(!vector.cases.some(other => other.id === definition.id), id);
  vector.cases.push({ ...definition, ...outcome });
};

const logEntries = { getMonitorCheckpoint: 'MONITOR_LOG_SIGNATURE', verifyCheckpointPolicy: 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED',
  verifyTlogProof: 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED', assertCheckpointLogSignature: 'CHECKPOINT_LOG_SIGNATURE_REQUIRED' };
for (const [entry, refused] of Object.entries(logEntries))
  for (const [identifier, expected] of [['key-id', 'VALID'], ['hint', refused]])
    await add(`log-${entry}-${identifier}`, { entry, role: 'log', identifier, log: 'k', admittedLogs: ['k'], admittedWitness: 'w',
      lines: [`k-log/${identifier}`, 'w-witness/hint'] }, expected);

const witnessEntries = { verifySubtreeCheckpoint: 'SUBTREE_WITNESS_KEY', verifySubtreeRequest: 'SUBTREE_WITNESS_KEY',
  verifySubtreeResponse: 'SUBTREE_WITNESS_KEY', postSignSubtree: 'SUBTREE_WITNESS_KEY', processSignSubtree: 'HTTP_403',
  processSignSubtreeBytes: 'HTTP_403', postAddCheckpoint: 'ADD_CHECKPOINT_RESPONSE', getMonitorCheckpoint: 'MONITOR_WITNESS_SIGNATURE',
  verifyCheckpointPolicy: 'TLOG_POLICY_QUORUM_NOT_MET', verifyTlogProof: 'TLOG_POLICY_QUORUM_NOT_MET', selectMlDsa87Key: 'NOTE_KEY_UNKNOWN' };
for (const [entry, refused] of Object.entries(witnessEntries))
  for (const identifier of ['hint', 'key-id']) {
    const withLog = ['getMonitorCheckpoint', 'verifyCheckpointPolicy', 'verifyTlogProof'].includes(entry);
    await add(`witness-${entry}-${identifier}`, { entry, role: 'witness', identifier,
      ...(entry === 'selectMlDsa87Key' ? {} : { log: 'l', lines: [...(withLog ? ['l-log/key-id'] : []), `k-witness/${identifier}`] }),
      ...(withLog ? { admittedLogs: ['l'] } : {}), admittedWitness: 'k' },
    identifier === 'key-id' ? refused : entry.startsWith('process') ? 'HTTP_200' : 'VALID');
  }

await add('log-both-identifiers-counted-once', { entry: 'processAddCheckpoint', role: 'log', log: 'k', admittedLogs: ['k'], admittedWitness: 'w',
  lines: ['k-log/hint', 'k-log/key-id'], reply: 'w-reply-k' }, 'HTTP_200');
await add('witness-both-identifiers-counted-once', { entry: 'verifyCheckpointPolicy', role: 'witness', log: 'l', admittedLogs: ['l'], admittedWitness: 'k',
  lines: ['l-log/key-id', 'k-witness/key-id', 'k-witness/hint'] }, 'VALID');

// The identifier is not signed. These three rewrite it to that of the role in which
// the verifier admits the key. An accepted result is a limit, not a use to copy.
await add('limit-log-signature-relabelled-as-witness-is-not-detected', { entry: 'verifySubtreeCheckpoint', role: 'witness', log: 'k', admittedWitness: 'k',
  lines: ['k-log/hint'],
  reason: 'The log and witness signatures of one key and name cover the same input. The verifier admits the key as a witness and cannot see that the log made this signature.' }, 'VALID');
await add('limit-witness-signature-relabelled-as-log-is-not-detected', { entry: 'processAddCheckpoint', role: 'log', log: 'l', admittedLogs: ['k'], admittedWitness: 'w',
  lines: ['k-witness/key-id'], reply: 'w-reply-l',
  reason: 'The caller admits the witness key, under its witness name, as a log key for this origin. The signature then verifies as a log signature.' }, 'HTTP_200');
await add('witness-signature-relabelled-as-log-refused-by-policy-origin', { entry: 'verifyCheckpointPolicy', role: 'log', log: 'l', admittedLogs: ['k'],
  lines: ['k-witness/key-id'],
  reason: 'A policy counts a log key only when its name equals the checkpoint origin. The witness name differs from the origin.' }, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED');

assert.equal(vector.cases.length, 35);
const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/role-identifiers.json', import.meta.url), text);
console.log('role identifier vectors', createHash('sha256').update(text).digest('hex'), vector.cases.map(item => `${item.id}:${item.expected}`).join('\n'));
