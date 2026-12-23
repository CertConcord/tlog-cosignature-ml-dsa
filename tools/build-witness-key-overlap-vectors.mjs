// Freeze add-checkpoint exchanges in which a witness cosigns with its new key and with
// its previous one. Log signatures and the ML-DSA-44 cosignature are stored in earlier
// vectors. New signatures are ML-DSA-87 only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { subtreeInput } from '../reference/extension.mjs';
import { checkpoints, runCase, sha, sourcePaths } from '../reference/witness-key-overlap-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const rotation = JSON.parse(read('vectors/key-rotation.json'));
const at = 1700000050, name = rotation.keys['witness-old'].name;
const pairs = { new: generateKeyPairSync('ml-dsa-87'), 'old-87': generateKeyPairSync('ml-dsa-87') };
const vector = {
  schemaVersion: 1,
  scope: 'One add-checkpoint response with the cosignatures of a new and a previous witness key',
  source: { witness: 'c2spWitness', cosignature: 'c2spCosignature', signedNote: 'c2spNote', checkpoint: 'c2spCheckpoint' },
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(read(path))])),
  at, maxFutureSkew: 30,
  keys: Object.fromEntries(Object.entries(pairs).map(([id, { publicKey }]) => [id, publicKey.export({ format: 'der', type: 'spki' }).toString('hex')])),
  signatures: {}, cases: [],
};
const cosign = (id, key, checkpoint, witness = name, timestamp = at) => {
  const { origin, size, rootHex } = checkpoints[checkpoint];
  vector.signatures[id] = { key, checkpoint, name: witness, timestamp, base64: sign(null, subtreeInput({ name: witness, origin, start: 0n, end: BigInt(size),
    root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) }), { key: pairs[key].privateKey, context: Buffer.alloc(0) }).toString('base64') };
};
// With this name the two witness lines leave one free byte in the monitor limit.
const longest = 'w'.repeat(68);
for (const key of ['new', 'old-87']) {
  for (const checkpoint of ['one', 'next', 'many']) cosign(`${key}-${checkpoint}`, key, checkpoint);
  cosign(`${key}-large`, key, 'large', longest);
}
cosign('old-87-one-earlier', 'old-87', 'one', name, at - 1);

const add = async (id, item, expected, signerCalls, extra = {}) => {
  const definition = { id: 'witness-overlap-' + id, checkpoint: 'one', logs: ['log-ed', 'log-87'], name, key: 'new', sign: 'new-one', ...item };
  const outcome = await runCase(vector, definition);
  assert.deepEqual(outcome, { ...outcome, expected, signerCalls, ...extra }, id);
  assert(!vector.cases.some(other => other.id === definition.id), id);
  vector.cases.push({ ...definition, ...outcome });
};
const old44 = { previous: 'old-44', previousSign: 'old-44' }, old87 = { previous: 'old-87', previousSign: 'old-87-one' };
const reads = { client: 'VALID', monitor: 'VALID' }, fails = { client: 'ADD_CHECKPOINT_RESPONSE', monitor: 'MONITOR_WITNESS_SIGNATURE' };

await add('mldsa44-to-mldsa87', old44, 'HTTP_200', [1, 1], { responseLines: 2, readers: { new: reads, 'old-44': reads } });
await add('mldsa87-to-mldsa87', old87, 'HTTP_200', [1, 1], { responseLines: 2, readers: { new: reads, 'old-87': reads } });
await add('without-previous-key', { absent: 'old-44' }, 'HTTP_200', [1, 0], { responseLines: 1, readers: { new: reads, 'old-44': fails } });
const state = { size: 1, rootHex: rotation.checkpoints.first.rootHex, timestamp: 1700000000 };
const { proof } = rotation.cases.find(item => item.id === 'key-rotation-state-continues');
const next = { checkpoint: 'next', logs: ['rotation-log'], old: 1, proof, state, sign: 'new-next', previous: 'old-87', previousSign: 'old-87-next' };
await add('state-moves-once', next, 'HTTP_200', [1, 1], { responseLines: 2 });
const many = { checkpoint: 'many', sign: 'new-many', previous: 'old-87', previousSign: 'old-87-many' };
await add('63-log-lines', { ...many, logs: 63 }, 'HTTP_200', [1, 1], { readers: { new: reads, 'old-87': reads } });
const large = { checkpoint: 'large', logs: 15, name: longest, sign: 'new-large', previous: 'old-87', previousSign: 'old-87-large' };
await add('monitor-bytes-at-limit', large, 'HTTP_200', [1, 1], { monitorBytes: 1055017, readers: { new: reads, 'old-87': reads } });

// Refused before either signer is called.
const none = [0, 0];
await add('64-log-lines', { ...many, logs: 64 }, 'HTTP_400', none);
await add('monitor-bytes-over-limit', { ...large, name: longest + 'w' }, 'HTTP_400', none);
await add('malformed-request', { ...old44, malformed: true }, 'HTTP_400', none);
await add('unknown-origin', { ...old44, unknownOrigin: true }, 'HTTP_404', none);
await add('no-log-signature', { ...old44, lines: false, logs: ['log-ed'], checkpoint: 'one' }, 'HTTP_400', none);
await add('log-key-not-admitted', { ...old44, logs: ['rotation-log'] }, 'HTTP_403', none);
await add('old-size-above-checkpoint', { ...old44, old: 2 }, 'HTTP_400', none);
await add('old-size-differs', { ...next, old: 0, proof: [] }, 'HTTP_409', none, { body: '1\n' });
await add('old-size-differs-before-monitor-limit', { ...many, logs: 64, old: 3 }, 'HTTP_409', none, { body: '0\n' });
await add('conflicting-tree', { ...next, checkpoint: 'other-next' }, 'HTTP_422', none);
await add('clock-behind-state', { ...next, state: { ...state, timestamp: at + 1 } }, 'ADD_CHECKPOINT_CLOCK', none);
for (const [id, item] of Object.entries({
  'same-key-twice': { previous: 'new', previousSign: 'new-one' },
  'previous-key-is-mldsa87-log-key': { previous: 'log-87', previousSign: 'old-87-one' },
  'previous-key-is-mldsa44-log-key': { logs: ['log-87', 'log-44'], previous: 'log-44', previousSign: 'old-44' },
  'same-key-hint': { name: 'witness.example', key: 'collision-first', previous: 'collision-second', previousSign: 'old-87-one' },
  'ed25519-previous-key': { logs: ['log-87'], previous: 'log-ed', previousSign: 'old-87-one' },
  'null-previous-key': { previous: null },
  'previous-key-without-signer': { previous: 'old-44', previousSign: null },
})) await add(id, item, 'ADD_CHECKPOINT_POLICY', none);

// A signer returns a wrong signature: no response and no record.
const refused = 'ADD_CHECKPOINT_SIGNER_SIGNATURE';
await add('new-signature-over-other-tree', { ...old44, sign: 'new-next' }, refused, [1, 0]);
await add('previous-signature-over-other-tree', { ...old87, previousSign: 'old-87-next' }, refused, [1, 1]);
await add('previous-signature-with-other-time', { ...old87, previousSign: 'old-87-one-earlier' }, refused, [1, 1]);
await add('previous-signature-by-new-key', { ...old87, previousSign: 'new-one' }, refused, [1, 1]);
await add('previous-signature-with-other-length', { ...old44, previousSign: 'old-87-one' }, refused, [1, 1]);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-key-overlap.json', import.meta.url), text);
console.log('witness key overlap vectors', vector.cases.length, sha(text));
for (const item of vector.cases) console.log(item.id, item.expected, item.signerCalls.join('/'), item.monitorBytes ?? '');
