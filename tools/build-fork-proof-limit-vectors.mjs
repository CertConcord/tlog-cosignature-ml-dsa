// Freeze forks between trees of up to 2^64 - 1 leaves, whose proofs have up to 65 hashes, and
// calls whose key IDs differ in one byte. The signatures are new ML-DSA-87 signatures, and
// their private keys are not kept. The lines of Ed25519 and ML-DSA-44 keys, and of the
// witnesses a87 and b87, come from the merged vectors.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { compareCheckpoints } from '../reference/checkpoint-follow.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { equalTree, runCase, source, sourceVectors } from '../reference/fork-proof-limit-fixtures.mjs';
import { noteOf, policyOf, treeOf } from '../reference/names-and-comparisons-fixtures.mjs';

const at = 1700000100, L = source.origin;
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const vector = {
  schemaVersion: 1,
  scope: 'Forks between trees of up to 2^64 - 1 leaves, and key IDs that differ in one byte',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors, at, entryAscii: 'equal',
  checkpoints: { one: { origin: L, size: '1', rootHex: source.rootHex } },
  keys: {}, verifierKeys: {}, lines: {}, signatures: [], proofs: {}, cases: [],
};
for (const [id, entries] of [['first', ['a']], ['other-first', ['x']]])
  vector.checkpoints[id] = { origin: L, size: '1', rootHex: treeOf(entries.map(entry => Buffer.from(entry))).root.toString('hex'), entries };
// All entries of these trees are the same. A fork has a size and a root of no such tree.
const two63 = 1n << 63n, large = { '2-63': two63, '2-63-plus-1': two63 + 1n, '2-64-minus-1': 2n * two63 - 1n };
const small = { 1: 1n, 3: 3n, 5: 5n, '2-63-minus-1': two63 - 1n };
const equal = (id, size) => {
  vector.checkpoints[id] = { origin: L, size: String(size) };
  vector.checkpoints[id].rootHex = equalTree(vector, id).root.toString('hex');
};
for (const [id, size] of Object.entries(large)) equal(id, size);
equal('same-3', 3n);
for (const [id, size] of Object.entries(small)) vector.checkpoints[`fork-${id}`] = { origin: L, size: String(size), rootHex: sha256('another tree').toString('hex') };

const pairs = {}, ids = {};
const logKeyType = Buffer.from(source.vkeys['log-87'].split('+').slice(2).join('+'), 'base64').subarray(0, -2592);
const witnessKeyType = Buffer.from(source.vkeys.a87.split('+').slice(2).join('+'), 'base64').subarray(0, -2592);
function addKey(id, name, pair, keyID, keyType) {
  pairs[id] = pair;
  ids[id] = keyID;
  const spki = pair.publicKey.export({ format: 'der', type: 'spki' });
  vector.keys[id] = { name, algorithm: 'ml-dsa-87', spkiHex: spki.toString('hex') };
  vector.verifierKeys[id] = `${name}+${keyID.toString('hex')}+${Buffer.concat([keyType, spki.subarray(-2592)]).toString('base64')}`;
}
// Two keys of one name whose IDs differ in the last byte only.
function nearKeys(name, keyIDOf) {
  const seen = new Map();
  for (;;) {
    const pair = generateKeyPairSync('ml-dsa-87'), keyID = keyIDOf(name, pair.publicKey), start = keyID.toString('hex', 0, 3), other = seen.get(start);
    if (other && !other.keyID.equals(keyID)) return [other, { pair, keyID }];
    seen.set(start, { pair, keyID });
  }
}
const witnessPair = generateKeyPairSync('ml-dsa-87');
addKey('witness', 'witness.example/new', witnessPair, mlDsa87KeyID('witness.example/new', witnessPair.publicKey), witnessKeyType);
for (const [names, name, keyIDOf, keyType] of [[['log', 'log-near'], L, mlDsa87C2spKeyID, logKeyType], [['near-a', 'near-b'], 'witness.example/near', mlDsa87KeyID, witnessKeyType]])
  for (const [index, { pair, keyID }] of nearKeys(name, keyIDOf).entries()) addKey(names[index], name, pair, keyID, keyType);

const signed = (key, input) => sign(null, input, { key: pairs[key].privateKey, context: Buffer.alloc(0) });
function record(key, input) {
  const inputSha256 = sha256(input).toString('hex'), found = vector.signatures.find(item => item.key === key && item.inputSha256 === inputSha256);
  if (found) return Buffer.from(found.base64, 'base64');
  const bytes = signed(key, input);
  vector.signatures.push({ key, inputSha256, base64: bytes.toString('base64') });
  return bytes;
}
function store(id, key, checkpoint, time = at) {
  const { name } = vector.keys[key], { origin, size, rootHex } = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(time));
  const signature = signed(key, subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(time) }));
  vector.lines[id] = `\u2014 ${name} ${Buffer.concat([ids[key], stamp, signature]).toString('base64')}\n`;
}
for (const checkpoint of Object.keys(vector.checkpoints)) if (checkpoint !== 'one') for (const key of ['log', 'witness']) store(`${key}-${checkpoint}`, key, checkpoint);
store('witness-one', 'witness', 'one');
store('witness-one-later', 'witness', 'one', at + 10);
store('near-a-one', 'near-a', 'one');

const inputs = {};
const add = (id, call, input) => { assert(!Object.hasOwn(inputs, id), id); inputs[id] = { call, ...input }; };
const signedNote = checkpoint => ({ checkpoint, lines: [`log-${checkpoint}`, `witness-${checkpoint}`] });
const policy = ['log <log>', 'witness a <witness>', 'quorum a'];

// Each of the calls that make evidence, for each pair of sizes.
for (const big of Object.keys(large)) for (const little of Object.keys(small)) for (const producer of ['compare', 'compare-older', 'views', 'witness-restore', 'log-restore'])
  add(`${producer}-${big}-${little}`, 'fork', { producer, smaller: signedNote(`fork-${little}`), larger: signedNote(big), policy });
for (const producer of ['compare', 'views', 'witness-restore']) add(`${producer}-2-63-plus-1-3-same-log`, 'fork', { producer, smaller: signedNote('same-3'), larger: signedNote('2-63-plus-1'), policy });
async function proofOf(big, little) {
  const smaller = noteOf(vector, signedNote(`fork-${little}`)), tree = equalTree(vector, big);
  const { evidence } = await compareCheckpoints(smaller, noteOf(vector, signedNote(big)), policyOf(vector, policy), { at, readTile: path => tree.read(path) });
  vector.proofs[`${big}-${little}`] = { computedRootHex: evidence.computedRoot.toString('hex'), proof: evidence.proof.map(hash => hash.toString('hex')) };
}
for (const big of Object.keys(large)) for (const little of Object.keys(small)) await proofOf(big, little);

// The calls that check evidence, with the proof as it is and with one change.
const variants = { '2-63': { 'as-it-is': {}, 'one-more-hash': { addCopy: true } },
  '2-63-plus-1': { 'as-it-is': {}, 'one-more-hash': { addCopy: true }, 'without-the-first': { drop: 0 }, 'without-the-last': { drop: 64 },
    'first-changed': { change: 0 }, 'middle-changed': { change: 32 }, 'last-changed': { change: 64 }, 'no-fork': null },
  '2-64-minus-1': { 'as-it-is': {}, 'one-more-hash': { addCopy: true } } };
for (const [big, edits] of Object.entries(variants)) for (const [id, edit] of Object.entries(edits)) for (const call of ['readEvidence', 'verifyInconsistency', 'witnessFaults'])
  add(`${call}-${big}-${id}`, call, { stored: signedNote(edit ? 'fork-3' : 'same-3'), received: signedNote(big), policy, proofOf: `${big}-3`, ...(edit && Object.keys(edit).length && { edit }) });

// A stored record whose origin is not a string.
const one = { checkpoint: 'one', lines: ['ed25519-none'] }, ed = { ...one, logKey: 'log-ed' };
for (const originForm of ['object', 'array']) add(`record-origin-${originForm}`, 'commitAddCheckpoint', { ...ed, reads: [{ checkpoint: 'one', timestamp: at, originForm }] });

// Each byte of a key ID alone. The last one is what a comparison of three bytes does not see.
const first = { stored: signedNote('first'), received: signedNote('first'), policy };
for (const idByte of [0, 1, 2, 3]) {
  const changed = { line: 'b87', idByte };
  add(`response-key-id-byte-${idByte}`, 'postAddCheckpoint', { ...one, witness: 'b87', reply: [changed] });
  add(`response-key-id-byte-${idByte}-and-own-line`, 'postAddCheckpoint', { ...one, witness: 'b87', reply: [changed, 'b87'] });
  add(`follow-log-key-id-byte-${idByte}`, 'compareCheckpoints', { ...first, received: { checkpoint: 'first', lines: [{ line: 'log-first', idByte }, 'witness-first'] } });
}
// A response with two lines of the witness.
const asked = ['log <log-ed>', 'witness a <witness> <url>', 'quorum a'];
for (const [id, reply] of [['own-line-twice', ['witness-one', 'witness-one']], ['two-valid-lines', ['witness-one', 'witness-one-later']]]) {
  add(`response-${id}`, 'postAddCheckpoint', { ...one, reply });
  add(`collect-${id}`, 'collectWitnessLines', { ...one, policy: asked, reply });
}

const idByte = 3, a87 = { line: 'a87', idByte }, listed = ['log <log-ed>', 'witness a <a87> <url>', 'quorum a'], unasked = ['log <log-ed>', 'witness a <a87>', 'quorum a'];
add('add-log-key-id-byte-3', 'processAddCheckpoint', { ...ed, lines: [{ line: 'ed25519-none', idByte }] });
add('add-previous-key-with-near-id', 'addWithPreviousKey', { ...ed, witness: 'near-a', previous: 'near-b' });
add('select-key-id-byte-3', 'selectMlDsa87Key', { idByte });
add('sign-subtree-with-near-previous-id', 'signSubtreeWithPreviousKey', { checkpoint: 'one', lines: ['near-a-one'], witness: 'near-a', previous: 'near-b' });
add('monitor-own-line-and-key-id-byte-3', 'getMonitorCheckpoint', { ...ed, lines: ['ed25519-none', a87, 'a87'], witness: 'a87' });
add('subtree-collect-key-id-byte-3', 'collectSubtreeSignatures', { ...one, lines: ['ed25519-none', a87], end: 1, policy: listed });
add('append-with-near-previous-id', 'appendWithPreviousKey', { checkpoint: 'first', entries: ['b'], logKey: 'log', previous: 'log-near' });
add('verifier-key-id-byte-3', 'parseVerifierKey', { key: 'a87', idByte });
add('policy-witness-key-id-byte-3', 'verifyCheckpointPolicy', { ...one, lines: ['ed25519-none', a87], policy: unasked });
add('publish-witness-key-id-byte-3', 'publishCheckpoint', { stored: { ...one, lines: ['ed25519-none', 'a87'] }, next: { ...one, lines: ['ed25519-none', a87] }, policy: unasked });
add('assert-log-key-id-byte-3', 'assertCheckpointLogSignature', { ...one, asked: { line: 'ed25519-none', idByte } });
add('subtree-request-44-key-id-byte-3', 'verifySubtreeRequest', { checkpoint: 'one', lines: [{ line: 'd44', idByte }], witness: 'd44' });
add('subtree-request-87-key-id-byte-3', 'verifySubtreeRequest', { checkpoint: 'one', lines: [a87], witness: 'a87' });
for (const [kind, keepLines] of [['listed', false], ['kept', true]])
  add(`collect-${kind}-key-id-byte-3`, 'collectWitnessLines', { ...one, lines: ['ed25519-none', a87], policy: listed, reply: ['a87'], ...(keepLines && { keepLines }) });
add('faults-broken-key-id-byte-3-and-own-line', 'witnessFaultsOfNotes', { stored: { checkpoint: 'first', lines: ['log-first', { line: 'witness-first', idByte, broken: true }, 'witness-first'] },
  received: signedNote('other-first'), policy });
add('restore-witness-key-id-byte-3', 'checkWitnessState', { notes: [{ checkpoint: 'first', lines: ['log-first', { line: 'witness-first', idByte }] }] });
add('parse-own-line-and-key-id-byte-3', 'parseCheckpointEnvelope', { ...one, lines: ['a87', a87] });
add('policy-witness-keys-with-near-ids', 'verifyCheckpointPolicy', { ...one, policy: ['log <log-ed>', 'witness a <near-a>', 'witness b <near-b>', 'quorum none'] });
add('subtree-signatures-key-id-byte-3', 'verifySubtreeSignatures', { checkpoint: 'one', idByte, policy: ['log <log-ed>', 'witness a <witness>', 'quorum a'] });

for (const [id, input] of Object.entries(inputs)) {
  const { expected, ...details } = await runCase(vector, { ...input, id: 'fork-proof-limit-' + id }, record);
  vector.cases.push({ id: 'fork-proof-limit-' + id, expected, ...(Object.keys(details).length && { details }), input });
}
const text = JSON.stringify(vector, null, 1) + '\n';
writeFileSync(new URL('../vectors/fork-proof-limit.json', import.meta.url), text);
console.log('fork-proof-limit vectors', vector.cases.length, 'signatures', vector.signatures.length, text.length);
