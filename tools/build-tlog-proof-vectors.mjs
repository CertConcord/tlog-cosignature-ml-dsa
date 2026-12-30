// Freeze tlog-proof parsing, formatting and offline verification cases. The size 7
// and 13 checkpoints come from add-checkpoint.json. New signatures are ML-DSA-87
// log and witness signatures, plus one ML-DSA-44 signature that stands for an
// external witness; every new key exists in memory only.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa44C2spKeyID, mlDsa44RawPublicKey, mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey, signedNoteKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { describeProof, proofBytes } from '../reference/tlog-proof-fixtures.mjs';
import { formatTlogProof, parseTlogProof, tlogLeafHash, verifyTlogProof } from '../reference/tlog-proof.mjs';
import { parseTlogPolicy } from '../reference/tlog-policy.mjs';
import { countingForCase, removeCountMarker } from '../reference/quorum-count-fixtures.mjs';
import { leafHash, treeHash } from './merkle-consistency-tree.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = bytes => bytes.toString('base64');
const node = (left, right) => createHash('sha256').update(Buffer.concat([Buffer.from([1]), left, right])).digest();
const sourceBytes = readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const at = 1700000100, logTime = 1700000000n, witnessTime = 1700000050n;
const origin = 'proof.example/log', witnessName = 'witness.example/proof87', externalName = 'witness.example/proof44';
const log = generateKeyPairSync('ml-dsa-87'), witness = generateKeyPairSync('ml-dsa-87'), external = generateKeyPairSync('ml-dsa-44');
const stamp = value => { const b = Buffer.alloc(8); b.writeBigUInt64BE(value); return b; };
const cosignature = (pair, name, id, size, root, timestamp) => `\u2014 ${name} ${b64(Buffer.concat([id, stamp(timestamp),
  sign(null, subtreeInput({ name, origin, start: 0n, end: size, root, timestamp }), { key: pair.privateKey, context: Buffer.alloc(0) })]))}\n`;
const logID = mlDsa87C2spKeyID(origin, log.publicKey);
const body = (size, root) => `${origin}\n${size}\n${b64(root)}\n`;
const checkpoint = (size, root) => `${body(size, root)}\n${cosignature(log, origin, logID, BigInt(size), root, logTime)}`;

// Records are 32 bytes long, so one can be passed where a leaf hash belongs.
const record = index => Buffer.from(`certconcord-tlog-proof-leaf-${String(index).padStart(4, '0')}`, 'ascii');
assert.equal(record(0).length, 32);
const leaves = Array.from({ length: 8 }, (_, index) => leafHash(record(index)));
const sourceLeaves = Array.from({ length: 13 }, (_, index) => leafHash(Buffer.from(source.leafPrefixAscii + index, 'ascii')));
assert.deepEqual(tlogLeafHash(record(3)), leaves[3]);
function inclusion(index, list) {
  if (list.length === 1) return [];
  let k = 1;
  while (k * 2 < list.length) k *= 2;
  return index < k ? [...inclusion(index, list.slice(0, k)), treeHash(list.slice(k))]
    : [...inclusion(index - k, list.slice(k)), treeHash(list.slice(0, k))];
}

const checkpoints = {};
for (const size of [1, 2, 3, 4, 5, 6, 8]) checkpoints[`size-${size}`] = checkpoint(size, treeHash(leaves.slice(0, size)));
const fiveRoot = treeHash(leaves.slice(0, 5));
checkpoints['size-5-witnessed'] = checkpoints['size-5']
  + cosignature(witness, witnessName, mlDsa87KeyID(witnessName, witness.publicKey), 5n, fiveRoot, witnessTime)
  + cosignature(external, externalName, mlDsa44C2spKeyID(externalName, external.publicKey), 5n, fiveRoot, witnessTime);
checkpoints['size-5-bad-log'] = checkpoints['size-5'].replace(/.(?==*\n$)/, value => value === 'A' ? 'Q' : 'A');
checkpoints['size-5-no-signature'] = body(5, fiveRoot);
for (const [size, id] of [[7, 'add-first-cosign-0-to-7'], [13, 'add-extend-7-to-13']]) {
  const item = source.cases.find(value => value.id === id);
  const wire = Buffer.from(item.wireUtf8Hex, 'hex').toString('utf8');
  checkpoints[`source-size-${size}`] = wire.slice(wire.indexOf('\n\n') + 2) + Buffer.from(item.responseUtf8Hex, 'hex').toString('utf8');
}
// Trees near 2^64 leaves: the sibling hashes are chosen and the root follows.
const chosen = label => createHash('sha256').update(`certconcord-tlog-proof-${label}`).digest();
const right = Array.from({ length: 63 }, (_, level) => chosen(`right-${level}`));
const left = Array.from({ length: 63 }, (_, level) => chosen(`left-${level}`));
const half = right.reduce((hash, sibling) => node(hash, sibling), leaves[0]);
const last = leaves[1];
checkpoints['size-2-63'] = checkpoint(2n ** 63n, half);
checkpoints['size-2-63-plus-1'] = checkpoint(2n ** 63n + 1n, node(half, last));
checkpoints['size-2-64-minus-1'] = checkpoint(2n ** 64n - 1n, left.reduce((hash, sibling) => node(sibling, hash), last));

const raw = key => key.export({ format: 'raw-public' });
const typed = (name, type, key) => `${name}+${signedNoteKeyID(name, Buffer.from([type]), key).toString('hex')}+${b64(Buffer.concat([Buffer.from([type]), key]))}`;
const keyOf = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const logLine = `log ${mlDsa87C2spVerifierKey(origin, log.publicKey)}`;
const witnessLines = `witness A ${mlDsa87WitnessVerifierKey(witnessName, witness.publicKey)}\nwitness B ${typed(externalName, 6, mlDsa44RawPublicKey(external.publicKey))}\ngroup W all A B\n`;
const policies = {
  log: `${logLine}\nquorum none\n`,
  witnessed: `${logLine}\n${witnessLines}quorum W\n`,
  source: `log ${typed(source.log.origin, 1, raw(keyOf(source.log.ed25519SpkiHex)))}\nwitness A ${mlDsa87WitnessVerifierKey(source.witness.name, keyOf(source.witness.spkiHex))}\nquorum A\n`,
};

const cases = [];
const add = item => { assert(!cases.some(other => other.id === item.id), item.id); cases.push({ ...item, id: 'tlog-proof-' + item.id }); };
const headOf = (index, hashes, extra) => `c2sp.org/tlog-proof@v1\n${extra === undefined ? '' : `extra ${extra}\n`}index ${index}\n${hashes.map(hash => b64(hash) + '\n').join('')}\n`;
const verify = (id, head, note, leaf, expected, { policy = 'log', settings = { at } } = {}) =>
  add({ id, kind: 'verify', head, checkpoint: note, leafHashHex: leaf.toString('hex'), policy, settings, expected });

// Every index of small trees.
for (const size of [1, 2, 3, 4, 5, 6, 8]) for (let index = 0; index < size; index++)
  verify(`size-${size}-index-${index}`, headOf(index, inclusion(index, leaves.slice(0, size))), `size-${size}`, leaves[index], 'VALID');
for (const size of [7, 13]) for (let index = 0; index < size; index++)
  verify(`source-size-${size}-index-${index}`, headOf(index, inclusion(index, sourceLeaves.slice(0, size))), `source-size-${size}`, sourceLeaves[index], 'VALID', { policy: 'source' });
// Large trees.
verify('size-2-63-index-0-63-hashes', headOf(0, right), 'size-2-63', leaves[0], 'VALID');
verify('size-2-63-plus-1-index-0-64-hashes', headOf(0, [...right, last]), 'size-2-63-plus-1', leaves[0], 'VALID');
verify('size-2-63-plus-1-last-index-1-hash', headOf(2n ** 63n, [half]), 'size-2-63-plus-1', last, 'VALID');
verify('size-2-64-minus-1-last-index', headOf(2n ** 64n - 2n, left), 'size-2-64-minus-1', last, 'VALID');
verify('size-2-63-plus-1-63-hashes', headOf(0, right), 'size-2-63-plus-1', leaves[0], 'TLOG_PROOF_INCLUSION');
verify('index-2-64-minus-1-equals-size', headOf(2n ** 64n - 1n, left), 'size-2-64-minus-1', last, 'TLOG_PROOF_INDEX_RANGE');
// Rejected inclusion.
const path = inclusion(2, leaves.slice(0, 5));
verify('index-equals-size', headOf(5, path), 'size-5', leaves[2], 'TLOG_PROOF_INDEX_RANGE');
verify('index-max-in-small-tree', headOf(2n ** 64n - 1n, path), 'size-5', leaves[2], 'TLOG_PROOF_INDEX_RANGE');
verify('other-leaf', headOf(2, path), 'size-5', leaves[3], 'TLOG_PROOF_INCLUSION');
verify('other-index', headOf(3, path), 'size-5', leaves[2], 'TLOG_PROOF_INCLUSION');
verify('hash-missing', headOf(2, path.slice(0, -1)), 'size-5', leaves[2], 'TLOG_PROOF_INCLUSION');
verify('hash-added', headOf(2, [...path, leaves[0]]), 'size-5', leaves[2], 'TLOG_PROOF_INCLUSION');
verify('hashes-swapped', headOf(2, [path[1], path[0], path[2]]), 'size-5', leaves[2], 'TLOG_PROOF_INCLUSION');
verify('no-hashes', headOf(2, []), 'size-5', leaves[2], 'TLOG_PROOF_INCLUSION');
verify('size-1-with-hash', headOf(0, [leaves[1]]), 'size-1', leaves[0], 'TLOG_PROOF_INCLUSION');
verify('checkpoint-of-other-size', headOf(2, path), 'size-6', leaves[2], 'TLOG_PROOF_INCLUSION');
verify('record-as-leaf-hash', headOf(2, path), 'size-5', record(2), 'TLOG_PROOF_INCLUSION');
verify('leaf-hash-31-bytes', headOf(2, path), 'size-5', leaves[2].subarray(1), 'TLOG_PROOF_LEAF_HASH');
verify('leaf-hash-33-bytes', headOf(2, path), 'size-5', Buffer.concat([leaves[2], Buffer.alloc(1)]), 'TLOG_PROOF_LEAF_HASH');
const eight = inclusion(0, leaves);
verify('interior-node-with-short-proof', headOf(0, eight.slice(1)), 'size-8', node(leaves[0], leaves[1]), 'TLOG_PROOF_INCLUSION');
verify('interior-node-with-shifted-index', headOf(1, inclusion(2, leaves).slice(1)), 'size-8', node(leaves[2], leaves[3]), 'TLOG_PROOF_INCLUSION');
// Checkpoint policy and order of the stages.
verify('witness-quorum-met', headOf(2, path), 'size-5-witnessed', leaves[2], 'VALID', { policy: 'witnessed', settings: { at, maxAge: 50 } });
verify('witness-quorum-missing', headOf(2, path), 'size-5', leaves[2], 'TLOG_POLICY_QUORUM_NOT_MET', { policy: 'witnessed' });
verify('witnesses-stale', headOf(2, path), 'size-5-witnessed', leaves[2], 'TLOG_POLICY_QUORUM_NOT_MET', { policy: 'witnessed', settings: { at, maxAge: 49 } });
verify('log-signature-bad', headOf(2, path), 'size-5-bad-log', leaves[2], 'TLOG_POLICY_LOG_SIGNATURE');
verify('policy-of-other-log', headOf(2, path), 'size-5', leaves[2], 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED', { policy: 'source' });
verify('policy-before-index', headOf(5, path), 'size-5', leaves[2], 'TLOG_POLICY_QUORUM_NOT_MET', { policy: 'witnessed' });
verify('index-before-inclusion', headOf(5, []), 'size-5', leaves[0], 'TLOG_PROOF_INDEX_RANGE');
// Extra data is outside every signature and hash.
for (const [id, extra] of [['extra', 'dnJmLXByb29m'], ['extra-changed', 'b3RoZXI='], ['extra-empty', '']])
  verify(id, headOf(2, path, extra), 'size-5', leaves[2], 'VALID');

// Parsing alone.
const parse = (id, head, expected, extra = {}) => add({ id: 'parse-' + id, kind: 'parse', head, checkpoint: 'size-5', expected, ...extra });
const good = headOf(2, path), H = 'c2sp.org/tlog-proof@v1\n', first = b64(path[0]) + '\n';
const longer = count => Array.from({ length: count }, (_, level) => chosen(`fill-${level}`));
parse('64-hashes', headOf(0, longer(64)), 'VALID');
parse('65-hashes', headOf(0, longer(65)), 'TLOG_PROOF_LIMIT');
parse('unverified-checkpoint', good, 'VALID', { checkpoint: 'size-5-bad-log' });
parse('unverified-inclusion', headOf(4, longer(2), 'AA=='), 'VALID');
parse('index-max', headOf(2n ** 64n - 1n, []), 'VALID');
parse('index-above-u64', headOf(2n ** 64n, []), 'TLOG_PROOF_INDEX');
parse('index-leading-zero', headOf('02', path), 'TLOG_PROOF_INDEX');
parse('index-negative', headOf('-1', path), 'TLOG_PROOF_INDEX');
parse('index-empty', headOf('', path), 'TLOG_PROOF_INDEX');
parse('index-trailing-space', headOf('2 ', path), 'TLOG_PROOF_INDEX');
parse('index-21-digits', headOf('1'.repeat(21), path), 'TLOG_PROOF_INDEX');
parse('index-missing', `${H}${first}\n`, 'TLOG_PROOF_SYNTAX');
parse('header-only', `${H}\n`, 'TLOG_PROOF_SYNTAX');
parse('header-v2', good.replace('@v1', '@v2'), 'TLOG_PROOF_SYNTAX');
parse('header-missing', good.slice(H.length), 'TLOG_PROOF_SYNTAX');
parse('header-crlf', good.replace('@v1\n', '@v1\r\n'), 'TLOG_PROOF_SYNTAX');
parse('leading-byte-order-mark', '\ufeff' + good, 'TLOG_PROOF_SYNTAX');
parse('leading-empty-line', '\n' + good, 'TLOG_PROOF_SYNTAX');
parse('two-extra-lines', good.replace('index', 'extra AA==\nextra AA==\nindex'), 'TLOG_PROOF_SYNTAX');
parse('extra-after-index', good.replace('index 2\n', 'index 2\nextra AA==\n'), 'TLOG_PROOF_HASH');
parse('extra-without-space', good.replace('index', 'extra\nindex'), 'TLOG_PROOF_SYNTAX');
parse('extra-unused-bits', headOf(2, path, 'AB=='), 'TLOG_PROOF_EXTRA');
parse('extra-missing-padding', headOf(2, path, 'AA'), 'TLOG_PROOF_EXTRA');
parse('extra-base64url', headOf(2, path, '-_-_'), 'TLOG_PROOF_EXTRA');
parse('extra-crlf', headOf(2, path, 'AA==\r'), 'TLOG_PROOF_EXTRA');
parse('hash-31-bytes', headOf(2, [path[0].subarray(1)]), 'TLOG_PROOF_HASH');
parse('hash-33-bytes', headOf(2, [Buffer.concat([path[0], Buffer.alloc(1)])]), 'TLOG_PROOF_HASH');
parse('hash-unused-bits', good.replace(first, first.replace(/.=\n/, value => `${'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(value[0]) + 1]}=\n`)), 'TLOG_PROOF_HASH');
parse('hash-crlf', good.replace(first, b64(path[0]) + '\r\n'), 'TLOG_PROOF_HASH');
parse('no-empty-line-before-checkpoint', good.slice(0, -1), 'TLOG_PROOF_HASH');
parse('two-empty-lines-before-checkpoint', good + '\n', 'SUBTREE_NAME');
parse('checkpoint-without-signature', good, 'CHECKPOINT_ENCODING', { checkpoint: 'size-5-no-signature' });
parse('empty-file', '', 'TLOG_PROOF_SYNTAX', { checkpoint: null });
parse('not-utf8', null, 'TLOG_PROOF_ENCODING', { checkpoint: null, fileHex: Buffer.concat([Buffer.from(H), Buffer.from([0xff, 0x0a])]).toString('hex') });
// Exactly 2 MiB and the next possible length. `<zeros:N>` is the base64 of N zero bytes.
const limit = 2097152, noteBytes = Buffer.byteLength(checkpoints['size-5']);
let fill = 0;
while ((limit - noteBytes - Buffer.byteLength(headOf(0, longer(fill), ''))) % 4 !== 0) fill++;
const zeros = (limit - noteBytes - Buffer.byteLength(headOf(0, longer(fill), ''))) / 4 * 3;
parse('2097152-bytes', headOf(0, longer(fill), `<zeros:${zeros}>`), 'VALID');
parse('2097156-bytes', headOf(0, longer(fill), `<zeros:${zeros + 3}>`), 'TLOG_PROOF_ENCODING');

// Formatting. The expected file is the head followed by the checkpoint.
const format = (id, index, hashes, extra, expected, note = 'size-5') => add({ id: 'format-' + id, kind: 'format', index: String(index),
  hashesHex: hashes.map(hash => hash.toString('hex')), extraHex: extra === null ? null : extra.toString('hex'), checkpoint: note,
  head: expected === 'VALID' ? headOf(index, hashes, extra === null ? undefined : b64(extra)) : null, expected });
format('without-extra', 2, path, null, 'VALID');
format('with-extra', 2, path, Buffer.from('vrf-proof'), 'VALID');
format('does-not-verify', 4, longer(2), null, 'VALID', 'size-5-bad-log');
format('64-hashes', 0, [...right, last], null, 'VALID', 'size-2-63-plus-1');
format('empty-extra', 2, path, Buffer.alloc(0), 'TLOG_PROOF_EXTRA');
format('65-hashes', 0, longer(65), null, 'TLOG_PROOF_LIMIT', 'size-2-63-plus-1');
format('hash-31-bytes', 2, [path[0].subarray(1)], null, 'TLOG_PROOF_HASH');
format('index-equals-size', 5, path, null, 'TLOG_PROOF_INDEX_RANGE');
format('index-negative', -1, path, null, 'TLOG_PROOF_INDEX');
format('index-above-u64', 2n ** 64n, path, null, 'TLOG_PROOF_INDEX');
format('checkpoint-without-signature', 2, path, null, 'CHECKPOINT_ENCODING', 'size-5-no-signature');

const vector = {
  schemaVersion: 1,
  scope: 'tlog-proof files: parsing, formatting and offline verification of one leaf hash under a tlog-policy',
  source: { proof: 'c2spProof', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', merkleTree: 'rfc6962MerkleHash' },
  sourceVectors: { 'vectors/add-checkpoint.json': sha(sourceBytes) },
  origin, recordPrefixAscii: 'certconcord-tlog-proof-leaf-', checkpoints, policies, cases,
};
for (const item of cases) {
  const counting = countingForCase(item.id);
  let outcome = 'VALID', value;
  try {
    if (item.kind === 'format') {
      value = formatTlogProof({ index: BigInt(item.index), proof: item.hashesHex.map(hex => Buffer.from(hex, 'hex')),
        checkpoint: checkpoints[item.checkpoint], unauthenticatedExtra: item.extraHex === null ? null : Buffer.from(item.extraHex, 'hex') });
      item.fileSha256 = sha(value);
      assert.deepEqual(value, proofBytes(vector, item));
    } else {
      const bytes = proofBytes(vector, item);
      item.fileBytes = bytes.length;
      item.fileSha256 = sha(bytes);
      const parsed = parseTlogProof(bytes);
      if (item.kind === 'verify') {
        const policy = parseTlogPolicy(Buffer.from(policies[item.policy]), counting);
        const result = verifyTlogProof(parsed, Buffer.from(item.leafHashHex, 'hex'), policy, item.settings);
        item.result = describeProof(removeCountMarker(result, counting));
      }
    }
  } catch (error) {
    outcome = error.code ?? String(error);
    if (outcome === 'TLOG_POLICY_QUORUM_NOT_MET') removeCountMarker(error, counting);
  }
  assert.equal(outcome, item.expected, item.id);
}
writeFileSync(new URL('../vectors/tlog-proof.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('tlog-proof vectors', cases.length, cases.reduce((sum, item) => ({ ...sum, [item.kind]: (sum[item.kind] ?? 0) + 1 }), {}));
