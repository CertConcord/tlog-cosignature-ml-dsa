// Freeze comparisons of a stored and a received checkpoint, and checks of the evidence
// of a fork. The Ed25519 and ML-DSA-44 lines are stored in earlier vectors. New
// signatures are ML-DSA-87 only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { compareCase, evidenceCase, sha, sourcePaths, treeOf } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const at = 1700000100, origin = 'log.example/follow';
const vector = {
  schemaVersion: 1,
  scope: 'Comparing a received checkpoint with the stored one, and evidence of a fork',
  source: { checkpoint: 'c2spCheckpoint', tiles: 'c2spTiles', policy: 'c2spPolicy', signedNote: 'c2spNote', cosignature: 'c2spCosignature' },
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(read(path))])),
  at, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-checkpoint-follow-', checkpoints: {}, keys: {}, lines: {}, cases: [], evidenceCases: [],
};
const pairs = {};
const addKey = (id, role, name) => {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
};
addKey('log', 'log', origin);
addKey('log2', 'log', origin);
addKey('other', 'log', 'log.example/other');
addKey('second', 'log', 'log.example/second');
addKey('w1', 'witness', 'witness.example/w1');
addKey('w2', 'witness', 'witness.example/w2');

const line = (id, key, checkpoint, timestamp = at, damage = false) => {
  const { name, role } = vector.keys[key], target = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (damage) signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint, timestamp: String(timestamp), ...(damage && { damaged: true }), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
};
// Every checkpoint gets a line `<id>` of the log key.
const checkpoint = (id, tree, { rootHex, extension, name = origin, key = 'log' } = {}) => {
  vector.checkpoints[id] = { origin: name, size: tree.size, tree };
  vector.checkpoints[id].rootHex = rootHex ?? treeOf(vector, id).root.toString('hex');
  if (rootHex) vector.checkpoints[id].rootIsNotOfTree = true;
  if (extension) vector.checkpoints[id].extension = extension;
  line(id, key, id);
};
const records = (size, changed) => ({ kind: 'records', size: String(size), ...(changed && { changed }) });
const forked = { 2: 'certconcord-checkpoint-follow-other-2' };
checkpoint('n0', records(0));
checkpoint('n0-bad', records(0), { rootHex: 'ab'.repeat(32) });
for (const size of [3, 5, 255, 256, 257, 300, 65536, 70000]) checkpoint(`n${size}`, records(size));
for (const size of [3, 5, 257, 70000]) checkpoint(`f${size}`, records(size, forked));
checkpoint('f5-extension', records(5, forked), { extension: 'extension' });
checkpoint('n1', records(1));
checkpoint('e1', { kind: 'equal', size: '1' });
checkpoint('e-large', { kind: 'equal', size: String(2n ** 63n + 1n) });
checkpoint('other5', records(5), { name: 'log.example/other', key: 'other' });
for (const id of ['n3', 'n5', 'f5']) {
  line(`${id}-log2`, 'log2', id);
  for (const witness of ['w1', 'w2']) line(`${id}-${witness}`, witness, id);
}
line('f5-w1-damaged', 'w1', 'f5', at, true);
line('n3-w1-old', 'w1', 'n3', at - 5000);
line('f5-w1-old', 'w1', 'f5', at - 5000);
line('f5-future', 'log', 'f5', at + 5000);
line('f5-last-second', 'log', 'f5', 2n ** 64n - 1n);
line('f5-zero', 'log', 'f5', 0);
line('f5-damaged', 'log', 'f5', at, true);
line('f5-log2-damaged', 'log2', 'f5', at, true);
// A listed log of another name signed this checkpoint.
line('f5-second', 'second', 'f5');

const side = value => typeof value === 'string' ? { checkpoint: value, lines: [value] } : { checkpoint: value[0], lines: value.slice(1) };
const log = 'log <log>', open = [log, 'quorum none'], one = [log, 'witness w1 <w1>', 'quorum w1'], both = ['log <log>', 'log <log2>', 'quorum none'], names = [log, 'log <second>', 'quorum none'];
const signed = 'MET', unmet = 'TLOG_POLICY_QUORUM_NOT_MET', wrongRoot = 'TLOG_POLICY_EMPTY_ROOT';
const evidenceOf = {};
const add = async (id, stored, received, expected, { policy = open, results, reads, ...extra } = {}) => {
  const definition = { id: 'checkpoint-follow-' + id, stored: side(stored), received: side(received), policy, ...extra };
  const { outcome } = await compareCase(vector, definition);
  assert.equal(outcome.expected, expected, `${id} ${JSON.stringify(outcome)}`);
  if (outcome.storedResult) assert.deepEqual([outcome.storedResult.policy, outcome.receivedResult.policy], results ?? [signed, signed], id);
  if (reads !== undefined) assert.equal(outcome.tileReads.length, reads, `${id} ${outcome.tileReads}`);
  vector.cases.push({ ...definition, ...outcome });
  if (outcome.evidence) evidenceOf[id] = { stored: definition.stored, received: definition.received, policy, evidence: outcome.evidence };
};

// Consistent checkpoints.
await add('newer', 'n3', 'n5', 'NEWER', { reads: 1 });
await add('older', 'n5', 'n3', 'OLDER', { reads: 1 });
await add('same', 'n5', 'n5', 'SAME', { reads: 0 });
await add('newer-than-empty', 'n0', 'n5', 'NEWER', { reads: 0 });
await add('both-empty', 'n0', 'n0', 'SAME', { reads: 0 });
await add('partial-tile-becomes-full', 'n255', 'n256', 'NEWER');
await add('second-tile-starts', 'n256', 'n257', 'NEWER');
await add('across-65536-records', 'n300', 'n70000', 'NEWER');
await add('from-65536-records', 'n65536', 'n70000', 'NEWER');
await add('older-across-65536-records', 'n70000', 'n300', 'OLDER');
await add('proof-of-64-hashes', 'e1', 'e-large', 'NEWER');
await add('ed25519-line-and-mldsa44-line', ['one', 'log-old'], ['one', 'mldsa44-valid'], 'SAME', { policy: ['log <log-old>', 'log <log-44>', 'quorum none'], reads: 0 });
await add('two-log-keys', 'n3', ['n5', 'n5-log2'], 'NEWER', { policy: both });

// The policy result does not change the comparison.
await add('newer-without-quorum', ['n3', 'n3', 'n3-w1'], 'n5', 'NEWER', { policy: one, results: [signed, unmet] });
await add('stored-witness-line-is-old', ['n3', 'n3', 'n3-w1-old'], ['n5', 'n5', 'n5-w1'], 'NEWER', { policy: one, maxAge: 3600 });
await add('newer-with-other-witness-list', ['n3', 'n3', 'n3-w2'], ['n5', 'n5', 'n5-w1'], 'NEWER', { policy: one, results: [unmet, signed] });

// Forks.
await add('fork-at-same-size', 'n5', 'f5', 'INCONSISTENT', { reads: 0 });
await add('fork-newer', 'n3', 'f5', 'INCONSISTENT', { reads: 1 });
await add('fork-older', 'n5', 'f3', 'INCONSISTENT', { reads: 1 });
await add('fork-second-tile', 'n256', 'f257', 'INCONSISTENT');
await add('fork-across-65536-records', 'n300', 'f70000', 'INCONSISTENT');
await add('fork-older-across-65536-records', 'f70000', 'n300', 'INCONSISTENT');
await add('fork-with-proof-of-64-hashes', 'n1', 'e-large', 'INCONSISTENT');
await add('stored-empty-tree-has-other-root', 'n0-bad', 'n5', 'INCONSISTENT', { results: [wrongRoot, signed], reads: 0 });
await add('received-empty-tree-has-other-root', 'n5', 'n0-bad', 'INCONSISTENT', { results: [signed, wrongRoot], reads: 0 });
await add('both-empty-trees-have-other-root', 'n0-bad', 'n0-bad', 'INCONSISTENT', { results: [wrongRoot, wrongRoot], reads: 0 });
await add('fork-without-quorum', ['n3', 'n3', 'n3-w1'], 'f5', 'INCONSISTENT', { policy: one, results: [signed, unmet] });
await add('fork-with-quorum', ['n3', 'n3', 'n3-w1'], ['f5', 'f5', 'f5-w1'], 'INCONSISTENT', { policy: one });
await add('fork-with-damaged-witness-line', ['n3', 'n3', 'n3-w1'], ['f5', 'f5', 'f5-w1-damaged'], 'INCONSISTENT', { policy: one, results: [signed, 'TLOG_POLICY_WITNESS_SIGNATURE'] });
await add('fork-with-old-witness-line', ['n3', 'n3', 'n3-w1-old'], ['f5', 'f5', 'f5-w1-old'], 'INCONSISTENT', { policy: one, maxAge: 3600, results: [signed, unmet] });
await add('fork-with-future-log-timestamp', 'n3', ['f5', 'f5-future'], 'INCONSISTENT', { results: [signed, 'TLOG_POLICY_LOG_SIGNATURE'] });
await add('fork-with-last-log-timestamp', 'n3', ['f5', 'f5-last-second'], 'INCONSISTENT', { results: [signed, 'TLOG_POLICY_LOG_SIGNATURE'] });
await add('fork-with-extension-line', 'n3', 'f5-extension', 'INCONSISTENT', { results: [signed, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED'] });
await add('fork-with-other-witness-list', ['n3', 'n3', 'n3-w2'], ['f5', 'f5', 'f5-w1'], 'INCONSISTENT', { policy: one, results: [unmet, signed] });
await add('fork-with-two-log-keys', 'n3', ['f5', 'f5-log2'], 'INCONSISTENT', { policy: both });
await add('fork-with-damaged-second-log-line', 'n3', ['f5', 'f5', 'f5-log2-damaged'], 'INCONSISTENT', { policy: both, results: [signed, 'TLOG_POLICY_LOG_SIGNATURE'] });
await add('fork-with-line-of-other-log-too', 'n3', ['f5', 'f5', 'f5-second'], 'INCONSISTENT', { policy: names });

// No verdict.
const small = 'tile/0/000.p/5';
await add('tile-read-fails', 'n3', 'n5', 'CHECKPOINT_FOLLOW_TILE', { tile: { fails: small } });
await add('tile-is-absent', 'n3', 'n5', 'TLOG_TILES_LENGTH', { tile: { absent: small } });
await add('tile-is-short', 'n3', 'n5', 'TLOG_TILES_LENGTH', { tile: { cut: small } });
await add('tile-is-damaged', 'n3', 'n5', 'TLOG_TILES_ROOT', { tile: { flip: small } });
await add('full-tile-is-damaged', 'n300', 'n70000', 'TLOG_TILES_ROOT', { tile: { flip: 'tile/0/001' } });
await add('fork-with-tiles-of-the-stored-tree', 'n3', 'f5', 'TLOG_TILES_ROOT', { tile: { from: 'n5' } });
await add('received-log-line-is-damaged', 'n3', ['f5', 'f5-damaged'], 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { reads: 0 });
await add('received-log-timestamp-is-zero', 'n3', ['f5', 'f5-zero'], 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { reads: 0 });
await add('received-log-key-is-not-listed', 'n3', ['f5', 'f5-log2'], 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { reads: 0 });
await add('received-log-line-is-of-other-log', 'n3', ['f5', 'f5-second'], 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { policy: names, reads: 0 });
await add('stored-log-key-is-not-listed', ['n3', 'n3-log2'], 'f5', 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { reads: 0 });
await add('other-origin', 'n3', 'other5', 'CHECKPOINT_FOLLOW_ORIGIN', { policy: [log, 'log <other>', 'quorum none'], reads: 0 });

// Evidence, checked alone.
const check = (id, base, expected, change = {}) => {
  const definition = { id: 'checkpoint-follow-evidence-' + id, ...structuredClone(base), ...change };
  const outcome = evidenceCase(vector, definition);
  assert.equal(outcome.expected, expected, `${id} ${JSON.stringify(outcome)}`);
  vector.evidenceCases.push({ ...definition, ...outcome });
};
for (const [id, base] of Object.entries(evidenceOf)) check(id, base, 'VALID');
const refused = 'CHECKPOINT_FOLLOW_EVIDENCE', fork = evidenceOf['fork-newer'], equal = evidenceOf['fork-at-same-size'], empty = evidenceOf['stored-empty-tree-has-other-root'];
const flipHex = hex => (parseInt(hex[0], 16) ^ 1).toString(16) + hex.slice(1);
const evidence = (base, change) => ({ evidence: { ...base.evidence, ...change } });
check('sides-exchanged', fork, 'VALID', { stored: fork.received, received: fork.stored });
check('computed-root-changed', fork, refused, evidence(fork, { computedRootHex: flipHex(fork.evidence.computedRootHex) }));
check('computed-root-is-the-signed-root', fork, refused, evidence(fork, { computedRootHex: vector.checkpoints.n3.rootHex }));
check('proof-changed', fork, refused, evidence(fork, { proof: fork.evidence.proof.map((hash, index) => index ? hash : flipHex(hash)) }));
check('proof-is-short', fork, refused, evidence(fork, { proof: fork.evidence.proof.slice(1) }));
check('proof-is-long', fork, refused, evidence(fork, { proof: [...fork.evidence.proof, fork.evidence.proof[0]] }));
check('proof-has-65-hashes', fork, refused, evidence(fork, { proof: Array(65).fill(fork.evidence.proof[0]) }));
check('no-proof', fork, refused, evidence(fork, { computedRootHex: null, proof: [] }));
check('proof-at-same-size', equal, refused, evidence(equal, { computedRootHex: vector.checkpoints.n5.rootHex }));
check('proof-with-empty-tree', empty, refused, evidence(empty, { computedRootHex: vector.checkpoints.n0.rootHex }));
// A valid proof between consistent checkpoints. The computed root is the signed root.
const honest = { stored: side('n3'), received: side('n5'), policy: open };
const honestTree = treeOf(vector, 'n5');
const leaves = [0, 1, 2, 3, 4].map(index => honestTree.read('tile/0/000.p/5').subarray(32 * index, 32 * index + 32).toString('hex'));
const joinHex = (a, b) => sha(Buffer.concat([Buffer.from([1]), Buffer.from(a, 'hex'), Buffer.from(b, 'hex')]));
const honestProof = [leaves[2], leaves[3], joinHex(leaves[0], leaves[1]), leaves[4]];
check('consistent-checkpoints', honest, refused, { evidence: { computedRootHex: vector.checkpoints.n3.rootHex, proof: honestProof } });
check('same-checkpoint', { ...honest, received: side('n3') }, refused, { evidence: { computedRootHex: null, proof: [] } });
check('empty-tree-with-its-root', { ...honest, stored: side('n0') }, refused, { evidence: { computedRootHex: null, proof: [] } });
check('log-line-is-damaged', fork, 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { received: side(['f5', 'f5-damaged']) });
check('log-key-is-not-listed', fork, 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { policy: ['log <log2>', 'quorum none'] });
check('log-line-is-of-other-log', fork, 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { received: side(['f5', 'f5-second']), policy: names });
check('other-origin', equal, 'CHECKPOINT_FOLLOW_ORIGIN', { received: side('other5'), policy: [log, 'log <other>', 'quorum none'] });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/checkpoint-follow.json', import.meta.url), text);
console.log('checkpoint follow vectors', vector.cases.length, vector.evidenceCases.length, sha(text));
