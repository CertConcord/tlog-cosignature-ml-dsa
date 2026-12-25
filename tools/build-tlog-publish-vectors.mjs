// Freeze publications of log checkpoints with a fixed order of the store operations. The
// ML-DSA-44 and Ed25519 lines are stored in tlog-policy.json. New signatures are ML-DSA-87
// only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { expectedOf, runCase, sourcePath } from '../reference/tlog-publish-fixtures.mjs';
import { leafHash, treeHash } from './merkle-consistency-tree.mjs';

const at = 1700000100, later = at + 60, future = at + 31, origin = 'log.example/publish';
const vector = {
  schemaVersion: 1,
  scope: 'The checkpoint that clients of a log read, when witness lines arrive after the log signature',
  source: { policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote' },
  sourceVectors: { [sourcePath]: sha(readFileSync(new URL(`../${sourcePath}`, import.meta.url))) },
  at, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-', checkpoints: {}, keys: {}, lines: {}, cases: [],
};
const tree = (id, size, who) => {
  const records = Array.from({ length: size }, (_, i) => Buffer.from(`${vector.recordPrefixAscii}${who}-${i}`));
  vector.checkpoints[id] = { origin, size, records: who, rootHex: treeHash(records.map(leafHash)).toString('hex') };
};
for (const [id, size, who] of [['two', 2, 'a'], ['three', 3, 'a'], ['four', 4, 'a'], ['other-three', 3, 'x'], ['other-four', 4, 'x']]) tree(id, size, who);
const pairs = {};
for (const [id, role, name] of [['log', 'log', origin], ['log-new', 'log', origin], ...['w1', 'w2', 'w3'].map(w => [w, 'witness', `witness.example/${w}`])]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
function line(id, key, checkpoint, timestamp = at, damaged = false) {
  const { name, role } = vector.keys[key], { size, rootHex } = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (damaged) signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint, timestamp, ...(damaged && { damaged }), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
}
for (const checkpoint of ['two', 'three', 'four', 'other-three', 'other-four']) for (const key of ['log', 'w1', 'w2']) line(`${key}-${checkpoint}`, key, checkpoint);
line('w3-three', 'w3', 'three');
line('log-new-three', 'log-new', 'three');
line('log-new-four', 'log-new', 'four');
for (const key of ['log', 'w1', 'w2']) line(`${key}-three-later`, key, 'three', later);
line('log-four-later', 'log', 'four', later);
line('w1-three-future', 'w1', 'three', future);
line('w1-three-far-future', 'w1', 'three', future + 100);
line('w2-three-future', 'w2', 'three', future);
line('log-three-future', 'log', 'three', future);
line('w1-three-damaged', 'w1', 'three', at, true);
line('log-three-damaged', 'log', 'three', at, true);

async function add(id, policy, stored, calls, steps, expected, extra = {}) {
  const item = { id: 'tlog-publish-' + id, policy, stored, calls: Object.fromEntries(Object.entries(calls).map(([name, call]) => [name, call.note ? call : { note: call }])), steps, ...extra };
  const { outcome } = await runCase(vector, item);
  assert.equal(expectedOf(outcome), expected, `${id} ${JSON.stringify(outcome)}`);
  vector.cases.push({ ...item, expected, ...outcome });
}
const note = (checkpoint, ...keys) => ({ checkpoint, lines: keys.map(key => key.includes('-three') || key.startsWith('=') ? key.replace('=', '') : `${key}-${checkpoint}`) });
const entry = id => `witness ${id} <${id}>`;
const both = ['log <log>', entry('w1'), entry('w2'), 'group q all w1 w2', 'quorum q'], any = [...both.slice(0, 3), 'group q any w1 w2', 'quorum q'];
const none = ['log <log>', 'quorum none'], UNMET = 'PUBLISHED_UNMET', MET = 'PUBLISHED_MET', KEPT = 'KEPT_MET';
const one = (id, policy, stored, next, expected, extra) => add(id, policy, stored, { a: next }, ['a finish'], expected, extra);

// From the first publication to the first quorum.
await one('first-with-the-log-line-only', both, null, note('three', 'log'), UNMET);
await one('first-with-quorum', both, null, note('three', 'log', 'w1', 'w2'), MET);
await one('first-with-lines-in-another-order', both, null, note('three', 'w2', 'w1', 'log'), MET);
await one('second-witness-completes-the-quorum', both, note('three', 'log', 'w1'), note('three', 'log', 'w2'), MET);
await one('still-no-quorum', [...both.slice(0, 3), entry('w3'), 'group q all w1 w2 w3', 'quorum q'], note('three', 'log', 'w1'), note('three', 'log', 'w2'), UNMET);
await one('larger-while-none-has-quorum', both, note('three', 'log', 'w1'), note('four', 'log'), UNMET);
await one('policy-without-witnesses', none, null, note('three', 'log'), MET);
await one('policy-without-witnesses-larger', none, note('three', 'log'), note('four', 'log'), MET);

// The same tree again.
await one('new-log-line-keeps-the-witness-lines', both, note('three', 'log', 'w1', 'w2'), note('three', 'log-three-later'), MET, { at: later });
await one('older-log-line-is-not-used', both, note('three', 'log-three-later', 'w1', 'w2'), note('three', 'log'), MET, { at: later });
await one('later-witness-line-is-used', both, note('three', 'log', 'w1', 'w2'), note('three', 'log', 'w1-three-later'), MET, { at: later });
await one('older-witness-line-is-not-used', both, note('three', 'log', 'w1-three-later', 'w2'), note('three', 'log', 'w1'), MET, { at: later });
await one('equal-note-is-not-written', both, note('three', 'log', 'w1', 'w2'), note('three', 'log', 'w1', 'w2'), MET);
await one('part-of-the-stored-lines-is-not-written', both, note('three', 'log', 'w1', 'w2'), note('three', 'log', 'w2'), MET);
await one('future-line-does-not-replace-a-counted-one', both, note('three', 'log', 'w1', 'w2'), note('three', 'log', 'w1-three-future'), MET);
await one('counted-line-replaces-a-future-one', both, note('three', 'log', 'w1-three-future', 'w2'), note('three', 'log', 'w1'), MET);
await one('two-future-lines-keep-the-earlier', both, note('three', 'log', 'w1-three-far-future', 'w2'), note('three', 'log', 'w1-three-future'), UNMET);
await one('future-line-counts-later', both, note('three', 'log', 'w1-three-future', 'w2'), note('three', 'log'), MET, { at: later });
await one('two-log-keys', ['log <log>', 'log <log-new>', ...both.slice(1)], note('three', 'log', 'w1', 'w2'), note('three', 'log-new'), MET);

// Other sizes and trees. A stored note can get its quorum when the time of a line is reached.
await one('larger-while-the-stored-quorum-is-in-the-future', both, note('three', 'log', 'w1', 'w2-three-future'), note('four', 'log'), 'KEPT_UNMET');
await one('larger-with-quorum-while-the-stored-quorum-is-in-the-future', both, note('three', 'log', 'w1', 'w2-three-future'), note('four', 'log', 'w1', 'w2'), MET);
await one('larger-without-quorum', both, note('three', 'log', 'w1', 'w2'), note('four', 'log'), KEPT);
await one('larger-with-one-of-two-witnesses', both, note('three', 'log', 'w1', 'w2'), note('four', 'log', 'w1'), KEPT);
await one('larger-with-quorum', both, note('three', 'log', 'w1', 'w2'), note('four', 'log', 'w1', 'w2'), MET);
await one('larger-with-quorum-over-one-without', both, note('three', 'log'), note('four', 'log', 'w1', 'w2'), MET);
await one('smaller-with-quorum', both, note('four', 'log', 'w1', 'w2'), note('three', 'log', 'w1', 'w2'), KEPT);
await one('smaller-with-quorum-over-one-without', both, note('four', 'log'), note('three', 'log', 'w1', 'w2'), 'KEPT_UNMET');
await one('other-tree-of-the-same-size', both, note('three', 'log', 'w1', 'w2'), note('other-three', 'log', 'w1', 'w2'), 'TLOG_PUBLISH_ROOT');
// The function does not compare trees of two sizes. compareCheckpoints finds this fork.
await one('larger-checkpoint-of-another-tree', both, note('three', 'log', 'w1', 'w2'), note('other-four', 'log', 'w1', 'w2'), MET);

// ML-DSA-44 witness lines and Ed25519 log lines, with and without an extension line.
const old = ['log <log-ed>', 'witness d44 <d44>', 'witness a87 <a87>', 'group q all d44 a87', 'quorum q'], fixed = (checkpoint, ...lines) => ({ checkpoint, lines });
await one('mldsa44-witness-line-is-kept', old, fixed('none', 'ed25519-none', 'd44'), fixed('none', 'ed25519-none', 'a87'), MET);
await one('later-mldsa44-witness-line-is-used', old, fixed('none', 'ed25519-none', 'd44-old', 'a87'), fixed('none', 'ed25519-none', 'd44'), MET);
await one('future-mldsa44-line-does-not-replace-a-counted-one', old, fixed('none', 'ed25519-none', 'd44', 'a87'), fixed('none', 'ed25519-none', 'd44-future'), MET);
await one('other-extension-line-keeps-the-witness-lines', old, fixed('none', 'ed25519-none', 'd44', 'a87'), fixed('one', 'ed25519-one'), MET);
await one('other-extension-line-drops-the-old-log-line', ['log <log-ed>', 'log <log-87>', ...old.slice(1)], fixed('none', 'ed25519-none', 'mldsa87-valid', 'd44', 'a87'), fixed('one', 'ed25519-one'), MET);
await one('no-extension-line-drops-the-old-log-line', ['log <log-ed>', 'log <log-87>', ...old.slice(1)], fixed('one', 'ed25519-one', 'd44', 'a87'), fixed('none', 'mldsa87-valid'), MET);

// Lines of keys that the policy does not list.
const fill = (value, count, more = {}) => ({ ...value, fill: { count, ...more } });
await one('unlisted-lines-of-both-notes', both, fill(note('three', 'log', 'w1'), 1), note('three', 'log', 'w2', 'w3'), MET);
await one('unlisted-line-of-the-new-note-is-used', both, fill(note('three', 'log', 'w1', 'w2'), 2, { mark: 1 }), fill(note('three', 'log'), 1, { mark: 2 }), MET);
await one('unlisted-lines-with-another-extension-line', old, fill(fixed('none', 'ed25519-none', 'd44', 'a87'), 2), fill(fixed('one', 'ed25519-one'), 1, { mark: 3 }), MET);
await one('no-space-for-an-unlisted-line', both, fill(note('three', 'log', 'w1'), 62), note('three', 'log', 'w2'), MET);
await one('no-space-in-bytes-for-an-unlisted-line', both, fill(note('three', 'log', 'w1'), 1, { bytes: 776000 }), note('three', 'log', 'w2'), MET);

// A new note that is not usable does not reach the store.
const unread = (id, next, code, policy = both) => add(id, policy, note('three', 'log', 'w1', 'w2'), { a: next }, [], code);
await unread('new-note-with-a-damaged-witness-line', note('three', 'log', 'w1-three-damaged', 'w2'), 'TLOG_POLICY_WITNESS_SIGNATURE');
await unread('new-note-with-a-damaged-log-line', note('three', 'log-three-damaged', 'w1', 'w2'), 'TLOG_POLICY_LOG_SIGNATURE');
await unread('new-note-without-a-log-line', note('three', 'w1', 'w2'), 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED');
await unread('new-note-of-another-log', fixed('none', 'ed25519-none', 'a87'), 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED');
await unread('new-note-with-a-future-log-line', note('three', 'log-three-future', 'w1', 'w2'), 'TLOG_POLICY_LOG_SIGNATURE');
await unread('new-note-of-the-wrong-form', { text: `${origin}\n3\n` }, 'CHECKPOINT_ENCODING');

// A stored note that is not usable is never replaced.
const bad = (id, stored, code, policy = both, next = note('four', 'log', 'w1', 'w2')) => add(id, policy, stored, { a: next }, ['a read'], code);
await bad('stored-note-with-a-damaged-witness-line', note('three', 'log', 'w1-three-damaged', 'w2'), 'TLOG_PUBLISH_STORED');
await bad('stored-note-with-a-damaged-log-line', note('three', 'log-three-damaged', 'w1', 'w2'), 'TLOG_PUBLISH_STORED');
await bad('stored-note-without-a-listed-log-line', note('three', 'log-new', 'w1', 'w2'), 'TLOG_PUBLISH_STORED');
await bad('stored-note-of-the-wrong-form', { text: 'not a checkpoint\n' }, 'TLOG_PUBLISH_STORED');
await bad('stored-note-is-empty', { text: '' }, 'TLOG_PUBLISH_STORED');
await bad('stored-note-of-another-log', fixed('none', 'ed25519-none'), 'TLOG_PUBLISH_ORIGIN', ['log <log-ed>', ...both]);
await bad('stored-note-with-both-log-keys', note('three', 'log', 'log-new', 'w1', 'w2'), KEPT, ['log <log-new>', ...both.slice(1)], note('four', 'log-new'));

// Two collectors, lost answers and faults of the store.
const w1 = note('three', 'log', 'w1'), w2 = note('three', 'log', 'w2'), start = note('three', 'log'), two = { a: w1, b: w2 };
await add('two-collectors', both, start, two, ['a read', 'b read', 'a replace', 'b replace', 'b read', 'b replace'], `${UNMET}_AND_${MET}`);
await add('two-collectors-for-the-first-note', both, null, two, ['a read', 'b read', 'b replace', 'a finish'], `${MET}_AND_${UNMET}`);
await add('larger-quorum-is-stored-meanwhile', both, start, { a: w1, b: note('four', 'log', 'w1', 'w2') }, ['a read', 'b finish', 'a finish'], `${KEPT}_AND_${MET}`);
await add('quorum-is-stored-before-a-larger-note', both, note('three', 'log', 'w1'), { a: note('four', 'log'), b: w2 }, ['a read', 'b finish', 'a finish'], `${KEPT}_AND_${MET}`);
await add('loser-with-one-attempt', both, start, { a: w1, b: { note: w2, attempts: 1 } }, ['a read', 'b read', 'a replace', 'b replace'], `${UNMET}_AND_TLOG_PUBLISH_BUSY`);
const busy = ['b', 'c', 'd', 'e'], losing = busy.flatMap(id => ['a read', `${id} finish`, 'a replace']);
const changes = Object.fromEntries(busy.map((id, i) => [id, fill(start, 1, { mark: i + 1 })]));
await add('four-attempts-lost', both, start, { a: w1, ...changes }, losing, ['TLOG_PUBLISH_BUSY', ...busy.map(() => UNMET)].join('_AND_'));
await add('fourth-attempt-succeeds', both, start, { a: w1, ...changes }, [...losing.slice(0, 9), 'a read', 'a replace', 'e finish'], Array(5).fill(UNMET).join('_AND_'));
await add('future-line-of-the-new-note-is-added', both, note('three', 'log', 'w1'), { a: note('three', 'log', 'w2-three-future') }, ['a read', 'a replace'], UNMET);
await add('time-is-read-after-the-store', both, note('three', 'log', 'w1'), { a: note('three', 'log', 'w2-three-future') }, [`time ${later}`, 'a finish'], MET);
await add('clock-of-the-wrong-form', both, start, { a: w1 }, ['time -1', 'a read'], 'TLOG_PUBLISH_CLOCK');
await add('stopped-before-the-write', both, start, two, ['a read', 'b finish'], `STOPPED_AND_${UNMET}`);
await add('replace-throw', both, start, { a: w1 }, ['a read', 'a replace throw'], 'TLOG_PUBLISH_STORE');
await add('replace-write-then-throw', both, start, { a: w1 }, ['a read', 'a replace write-then-throw'], 'TLOG_PUBLISH_STORE');
await add('replace-write-then-throw-then-again', both, start, { a: w1, b: w1 }, ['a read', 'a replace write-then-throw', 'b read'], `TLOG_PUBLISH_STORE_AND_${UNMET}`);
await add('replace-no-value', both, start, { a: w1 }, ['a read', 'a replace no-value'], 'TLOG_PUBLISH_STORE');
await add('replace-write-then-one', both, start, { a: w1 }, ['a read', 'a replace write-then-one'], 'TLOG_PUBLISH_STORE');
for (const fault of ['throw', 'bytes', 'no-value']) await add('read-' + fault, both, start, { a: w1 }, [`a read ${fault}`], 'TLOG_PUBLISH_READ');

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-publish.json', import.meta.url), text);
console.log('tlog-publish vectors', vector.cases.length, sha(text), text.length);
