// Freeze pairs of checkpoints with the witness keys that signed both and the faults that
// the two statements of each key show. New signatures are ML-DSA-87 only, and their
// private keys are not kept. The ML-DSA-44 lines are stored in an earlier vector.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { computeSmallerRoot } from '../reference/checkpoint-follow.mjs';
import { sha, sourcePaths, storedCheckpoints, treeOf } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runCase } from '../reference/witness-faults-fixtures.mjs';

const at = 1700000100, first = at - 60, origin = 'log.example/faults';
const vector = {
  schemaVersion: 1,
  scope: 'Witness keys that signed two checkpoints whose statements cannot both be true',
  source: { cosignature: 'c2spCosignature', policy: 'c2spPolicy', signedNote: 'c2spNote' },
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(readFileSync(new URL(`../${path}`, import.meta.url)))])),
  at, recordPrefixAscii: 'certconcord-witness-faults-', checkpoints: {}, keys: {}, lines: {}, cases: [],
};
const pairs = {};
for (const [id, role, name] of [['log', 'log', origin], ['other-log', 'log', 'log.example/other'],
  ['w1', 'witness', 'witness.example/w1'], ['w1-new', 'witness', 'witness.example/w1'], ['w2', 'witness', 'witness.example/w2'],
  ['w3', 'witness', 'witness.example/w3'], ['w4', 'witness', 'witness.example/w4'], ['w5', 'witness', 'witness.example/w5']]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
const checkpoint = (id, tree, { name = origin, rootHex, extension } = {}) => {
  vector.checkpoints[id] = { origin: name, size: tree.size, tree };
  vector.checkpoints[id].rootHex = rootHex ?? treeOf(vector, id).root.toString('hex');
  if (rootHex) vector.checkpoints[id].rootIsNotOfTree = true;
  if (extension) vector.checkpoints[id].extension = extension;
};
const records = (size, changed) => ({ kind: 'records', size: String(size), ...(changed && { changed }) });
const forked = { 2: 'certconcord-witness-faults-other-2' };
for (const size of [0, 5, 7, 13, 300]) checkpoint(`n${size}`, records(size));
for (const size of [5, 7, 13, 300]) checkpoint(`f${size}`, records(size, forked));
checkpoint('n0-bad', records(0), { rootHex: 'ab'.repeat(32) });
checkpoint('n5-extension', records(5), { extension: 'extension' });
checkpoint('other5', records(5), { name: 'log.example/other' });
checkpoint('unlisted5', records(5), { name: 'log.example/unlisted' });
checkpoint('unlisted13', records(13), { name: 'log.example/unlisted' });
checkpoint('fork-of-one', records(1), { name: storedCheckpoints.one.origin });

// `<checkpoint>-<key>-<seconds>` is a line of the key at `first` plus the seconds. It is
// made when a case names it. `damaged` and `zero` replace the seconds.
const lineID = /^(.+?)-(log|other-log|w\d(?:-new)?)-(\d+|damaged|zero)$/;
function makeLine(id) {
  const match = lineID.exec(id);
  if (!match || vector.lines[id]) return;
  const [, name, key, when] = match, target = vector.checkpoints[name] ?? storedCheckpoints[name], stamp = Buffer.alloc(8);
  const timestamp = when === 'zero' ? 0 : first + (when === 'damaged' ? 0 : Number(when));
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name: vector.keys[key].name, origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (when === 'damaged') signature[100] ^= 1;
  const keyID = (vector.keys[key].role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(vector.keys[key].name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint: name, timestamp: String(timestamp), ...(when === 'damaged' && { damaged: true }), text: `\u2014 ${vector.keys[key].name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
}

const none = { computedRootHex: null, proof: [] };
async function proofOf(a, b) {
  const [smaller, larger] = [a, b].map(id => ({ id, size: BigInt(vector.checkpoints[id].size), root: Buffer.from(vector.checkpoints[id].rootHex, 'hex') })).sort((x, y) => Number(x.size - y.size));
  const { oldRoot, proof } = await computeSmallerRoot(smaller, larger, path => treeOf(vector, larger.id).read(path));
  return { computedRootHex: oldRoot.toString('hex'), proof: proof.map(hash => hash.toString('hex')) };
}
const log = 'log <log>', witnesses = ['w1', 'w2', 'w3'].map(id => `witness ${id} <${id}>`);
const majority = [log, 'log <other-log>', ...witnesses, 'group g 2 w1 w2 w3', 'quorum g'];
// A side is the checkpoint and its keys with times, for example "n5 log-0 w1-0". A word
// that starts with "=" is the ID of a line of the earlier vector.
const side = text => {
  const [name, ...lines] = text.split(' ');
  return { checkpoint: name, lines: lines.map(line => line.startsWith('=') ? line.slice(1) : line.startsWith('/') ? line.slice(1) : `${name}-${line}`) };
};
const add = (id, stored, received, expected, { evidence = none, policy = majority } = {}) => {
  const definition = { id: 'witness-faults-' + id, stored: side(stored), received: side(received), policy, evidence };
  for (const line of [...definition.stored.lines, ...definition.received.lines]) makeLine(line);
  const outcome = runCase(vector, definition);
  assert.equal(outcome.expected, expected, id);
  vector.cases.push({ ...definition, ...outcome });
};
const TREES = 'INCONSISTENT_TREES', LATER = 'SMALLER_LATER', EVIDENCE = 'CHECKPOINT_FOLLOW_EVIDENCE';
const fork = await proofOf('n5', 'f13'), older = await proofOf('f13', 'n5');

// Two inconsistent trees.
add('fork-with-one-common-key', 'n5 log-0 w1-0 w2-0', 'f13 log-10 w1-10 w3-10', `w1:${TREES}`, { evidence: fork });
add('fork-without-a-common-key', 'n5 log-0 w1-0', 'f13 log-10 w2-10', 'NO_COMMON_KEY', { evidence: fork });
add('fork-with-two-common-keys-in-policy-order', 'n5 log-0 w3-0 w1-0', 'f13 log-10 w1-10 w3-10', `w1:${TREES} w3:${TREES}`, { evidence: fork });
add('fork-in-one-second', 'n5 log-0 w1-0', 'f13 log-0 w1-0', `w1:${TREES}`, { evidence: fork });
add('fork-at-a-tile-boundary', 'n7 w1-0', 'f300 w1-10', `w1:${TREES}`, { evidence: await proofOf('n7', 'f300') });
add('two-roots-for-one-size', 'n5 log-0 w1-0', 'f5 log-10 w1-10', `w1:${TREES}`);
add('empty-tree-with-another-root', 'n0-bad log-0 w1-0', 'n5 log-10 w1-10', `w1:${TREES}`);
add('empty-tree-with-another-root-signed-twice', 'n0-bad log-0 w1-0', 'n0-bad log-10 w1-10', 'w1:NONE');
add('fork-without-a-proof', 'n5 log-0 w1-0', 'f13 log-10 w1-10', 'w1:NONE');

// A smaller size at a later time.
add('smaller-size-later', 'n13 log-0 w1-0', 'n5 log-10 w1-10', `w1:${LATER}`);
add('smaller-size-one-second-later', 'n13 log-0 w1-0', 'n5 log-1 w1-1', `w1:${LATER}`);
add('smaller-size-later-notes-exchanged', 'n5 log-10 w1-10', 'n13 log-0 w1-0', `w1:${LATER}`);
add('empty-tree-later', 'n5 log-0 w1-0', 'n0 log-10 w1-10', `w1:${LATER}`);
add('two-sizes-in-one-second', 'n13 log-0 w1-0', 'n5 log-0 w1-0', 'w1:NONE');
add('larger-size-later', 'n5 log-0 w1-0', 'n13 log-10 w1-10', 'w1:NONE');
add('larger-size-after-the-empty-tree', 'n0 log-0 w1-0', 'n5 log-10 w1-10', 'w1:NONE');
add('smaller-size-later-from-another-key', 'n13 log-0 w1-0', 'n5 log-10 w2-10', 'NO_COMMON_KEY');
add('only-one-key-goes-back', 'n13 log-0 w1-0 w2-10', 'n5 log-10 w1-10 w2-0', `w1:${LATER} w2:NONE`);
add('fork-without-a-proof-smaller-size-later', 'f13 log-0 w1-0', 'n5 log-10 w1-10', `w1:${LATER}`);
add('smaller-size-later-in-the-future', 'n13 w1-0', 'n5 w1-100000', `w1:${LATER}`);
add('smaller-size-later-with-an-extension-line', 'n13 w1-0', 'n5-extension w1-10', `w1:${LATER}`);

// Both faults.
add('both-faults', 'f13 log-0 w1-0', 'n5 log-10 w1-10', `w1:${TREES}+${LATER}`, { evidence: older });
add('both-faults-notes-exchanged', 'n5 log-10 w1-10', 'f13 log-0 w1-0', `w1:${TREES}+${LATER}`, { evidence: older });
add('both-faults-for-one-of-two-keys', 'f13 log-0 w1-0 w2-10', 'n5 log-10 w1-10 w2-0', `w1:${TREES}+${LATER} w2:${TREES}`, { evidence: older });

// One statement twice.
add('refresh', 'n13 log-0 w1-0', 'n13 log-10 w1-10', 'w1:NONE');
add('refresh-notes-exchanged', 'n13 log-10 w1-10', 'n13 log-0 w1-0', 'w1:NONE');
add('same-bytes', 'n13 log-0 w1-0', 'n13 log-0 w1-0', 'w1:NONE');

// Evidence that does not hold names nobody.
const { computedRootHex, proof } = fork, flip = hash => `${hash[0] === '0' ? '1' : '0'}${hash.slice(1)}`;
const bad = (id, evidence, stored = 'n5 log-0 w1-0', received = 'f13 log-10 w1-10') => add(id, stored, received, EVIDENCE, { evidence });
bad('proof-is-of-other-checkpoints', await proofOf('n7', 'f13'));
bad('proof-is-of-another-larger-tree', await proofOf('n5', 'f300'));
bad('proof-is-changed', { computedRootHex, proof: [flip(proof[0]), ...proof.slice(1)] });
bad('computed-root-is-changed', { computedRootHex: flip(computedRootHex), proof });
bad('proof-without-a-computed-root', { computedRootHex: null, proof });
bad('computed-root-without-a-proof', { computedRootHex, proof: [] });
bad('proof-shows-one-tree', await proofOf('f5', 'f13'), 'f5 log-0 w1-0', 'f13 log-10 w1-10');
bad('proof-shows-one-tree-smaller-size-later', await proofOf('n5', 'n13'), 'n13 log-0 w1-0', 'n5 log-10 w1-10');
bad('proof-for-one-size', fork, 'n5 log-0 w1-0', 'f5 log-10 w1-10');
bad('proof-for-a-refresh', fork, 'n13 log-0 w1-0', 'n13 log-10 w1-10');

// Lines.
add('damaged-line-of-one-key', 'n5 log-0 w1-damaged w2-0', 'f13 log-10 w1-10 w2-10', `w2:${TREES}`, { evidence: fork });
add('damaged-line-of-the-only-key', 'n13 log-0 w1-0', 'n5 log-10 w1-damaged', 'NO_COMMON_KEY');
add('line-with-time-zero', 'n5 log-0 w1-zero w2-0', 'f13 log-10 w1-10 w2-10', `w2:${TREES}`, { evidence: fork });
add('line-of-another-checkpoint', 'n13 log-0 w1-0', 'n5 log-10 /n7-w1-10', 'NO_COMMON_KEY');
add('no-log-line', 'n5 w1-0', 'f13 w1-10', `w1:${TREES}`, { evidence: fork });
add('damaged-log-line', 'n13 log-0 w1-0', 'n5 log-damaged w1-10', `w1:${LATER}`);
add('key-is-not-listed', 'n5 log-0 w5-0 w1-0', 'f13 log-10 w5-10 w1-10', `w1:${TREES}`, { evidence: fork });

// The policy.
const rotation = [log, ...witnesses.slice(0, 1), 'witness w1-new <w1-new>', 'group g any w1 w1-new', 'quorum g'];
add('old-and-new-key-of-one-name', 'n13 log-0 w1-0', 'n5 log-10 w1-new-10', 'NO_COMMON_KEY', { policy: rotation });
add('old-and-new-key-each-sign-both', 'n13 log-0 w1-0 w1-new-0', 'n5 log-10 w1-10 w1-new-10', `w1:${LATER} w1-new:${LATER}`, { policy: rotation });
add('key-outside-the-quorum', 'n13 log-0 w4-0', 'n5 log-10 w4-10', `w4:${LATER}`, { policy: [log, ...witnesses.slice(0, 1), 'witness w4 <w4>', 'quorum w1'] });
add('quorum-none', 'n13 log-0 w1-0', 'n5 log-10 w1-10', `w1:${LATER}`, { policy: [log, ...witnesses.slice(0, 1), 'quorum none'] });
add('checkpoints-of-two-logs', 'n13 w1-0', 'other5 w1-10', 'CHECKPOINT_FOLLOW_ORIGIN');
add('log-is-not-in-the-policy', 'unlisted13 w1-0', 'unlisted5 w1-10', 'WITNESS_FAULTS_ORIGIN');

// ML-DSA-44 lines of an earlier vector. They are all for one checkpoint.
const mixed = ['log <log-44>', ...witnesses.slice(0, 1), 'witness d <d44>', 'quorum none'];
add('mldsa44-on-both-sides', 'one =d44-old', 'one =d44', 'd:NONE', { policy: mixed });
add('mldsa44-on-one-side', 'one =d44 w1-0', 'fork-of-one w1-10', `w1:${TREES}`, { policy: mixed });
add('mldsa44-in-the-future', 'one =d44-old', 'one =d44-future', 'd:NONE', { policy: mixed });
for (const [id, line] of [['damaged', 'd44-bad'], ['short', 'd44-short'], ['with-time-zero', 'd44-zero']]) add(`mldsa44-line-${id}`, 'one =d44-old w1-0', `one =${line} w1-10`, 'w1:NONE', { policy: mixed });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-faults.json', import.meta.url), text);
console.log('witness-faults vectors', vector.cases.length, Object.keys(vector.lines).length, sha(text), text.length);
