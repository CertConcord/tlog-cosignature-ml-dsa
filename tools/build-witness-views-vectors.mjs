// Freeze comparisons of the checkpoints that witnesses serve to monitors. The Ed25519 and
// ML-DSA-44 lines are stored in earlier vectors. New signatures are ML-DSA-87 only, and
// their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha, sourcePaths, treeOf } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runViews } from '../reference/witness-views-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const at = 1700000100, origin = 'log.example/views';
const vector = {
  schemaVersion: 1,
  scope: 'Comparing the checkpoints that witnesses serve to monitors with the stored one and with each other',
  source: { monitorRetrieval: 'c2spWitness', checkpoint: 'c2spCheckpoint', tiles: 'c2spTiles', policy: 'c2spPolicy', cosignature: 'c2spCosignature' },
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(read(path))])),
  at, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-witness-views-', checkpoints: {}, keys: {}, lines: {}, cases: [],
};
const pairs = {};
const addKey = (id, role, name) => {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
};
addKey('log', 'log', origin);
addKey('log2', 'log', origin);
addKey('other', 'log', 'log.example/other');
for (const id of ['w1', 'w2', 'w3']) addKey(id, 'witness', `witness.example/${id}`);

const line = (id, key, checkpoint, timestamp = at, damage = false) => {
  const { name, role } = vector.keys[key], target = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  if (damage) signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint, timestamp: String(timestamp), ...(damage && { damaged: true }), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
};
const checkpoint = (id, size, changed, { rootHex, extension, name = origin, key = 'log' } = {}) => {
  const tree = { kind: 'records', size: String(size), ...(changed !== undefined && { changed: { [changed]: `certconcord-witness-views-other-${changed}` } }) };
  vector.checkpoints[id] = { origin: name, size: tree.size, tree };
  vector.checkpoints[id].rootHex = rootHex ?? treeOf(vector, id).root.toString('hex');
  if (rootHex) vector.checkpoints[id].rootIsNotOfTree = true;
  if (extension) vector.checkpoints[id].extension = extension;
  line(id, key, id);
};
for (const size of [0, 3, 5, 6, 300]) checkpoint(`n${size}`, size);
checkpoint('n0-bad', 0, undefined, { rootHex: 'ab'.repeat(32) });
// `a`: record 1 differs, so the tree forks from n3. `b`: record 4 differs, so it holds n3 but not n5.
for (const size of [5, 6]) { checkpoint(`a${size}`, size, 1); checkpoint(`b${size}`, size, 4); }
checkpoint('b300', 300, 4);
checkpoint('a5-extension', 5, 1, { extension: 'extension' });
checkpoint('other5', 5, undefined, { name: 'log.example/other', key: 'other' });

// The view `<checkpoint>-<witness>` has the log line and the line of that witness.
const serve = (id, ...witnesses) => {
  for (const witness of witnesses) if (!vector.lines[`${id}-${witness}`]) line(`${id}-${witness}`, witness, id);
  return { checkpoint: id, lines: [id, ...witnesses.map(witness => `${id}-${witness}`)] };
};
line('n5-w1-old', 'w1', 'n5', at - 3601);
line('n5-w1-last', 'w1', 'n5', at - 3600);
line('a5-w1-old', 'w1', 'a5', at - 3601);
line('n5-w1-damaged', 'w1', 'n5', at, true);
line('a5-w1-damaged', 'w1', 'a5', at, true);
line('n5-w1-future', 'w1', 'n5', at + 31);
line('n5-w1-zero', 'w1', 'n5', 0);
line('n5-damaged', 'log', 'n5', at, true);
line('a5-log2-damaged', 'log2', 'a5', at, true);
line('a5-future', 'log', 'a5', at + 31);

const view = (id, ...lines) => ({ checkpoint: id, lines });
const stored = id => ({ checkpoint: id, lines: [id] });
const base = ['log <log>', 'witness w1 <w1>', 'witness w2 <w2>', 'witness w3 <w3>', 'group any any w1 w2 w3', 'quorum any'];
const signed = 'MET', maxAge = 3600;
// Views are given in the order w1, w2, w3. Each witness has its own server.
const add = async (id, start, replies, expected, { results, reads, evidence = [], unverified = [], newest, policy = base, prefixes, ...extra } = {}) => {
  const names = ['w1', 'w2', 'w3'].slice(0, replies.length), ids = ['a', 'b', 'c'];
  const definition = { id: 'witness-views-' + id, policy, stored: typeof start === 'string' ? stored(start) : start,
    servers: Object.fromEntries(replies.map((reply, index) => [ids[index], reply])),
    prefixes: prefixes ?? Object.fromEntries(names.map((name, index) => [name, ids[index]])), maxAge, ...extra };
  const { outcome } = await runViews(vector, definition);
  const context = `${id} ${JSON.stringify({ ...outcome, evidence: outcome.evidence?.map(({ sources }) => sources) })}`;
  assert.equal(outcome.expected, expected, context);
  if (outcome.witnesses) {
    assert.deepEqual(outcome.witnesses.map(({ result }) => result), outcome.witnesses.map((_, index) => results?.[index] ?? (index < replies.length ? 'VALID' : 'WITNESS_NO_PREFIX')), context);
    assert.deepEqual(outcome.evidence.map(({ sources }) => sources.join(' ')), evidence, context);
    assert.deepEqual(outcome.unverified.map(({ source, code }) => `${source} ${code}`), unverified, context);
    assert.deepEqual(outcome.newest && `${outcome.newest.source} ${outcome.newest.policy}`, newest ?? null, context);
  }
  if (reads !== undefined) assert.equal(outcome.tileReads.length, reads, context);
  vector.cases.push({ ...definition, ...outcome });
};
const n5 = serve('n5', 'w1'), b6 = serve('b6', 'w2'), n6 = serve('n6', 'w2');

// Consistent views.
await add('all-have-the-stored-checkpoint', 'n5', [n5, serve('n5', 'w2')], 'CONSISTENT', { reads: 0, newest: 'stored TLOG_POLICY_QUORUM_NOT_MET' });
await add('newer-views', 'n3', [n5, n6], 'CONSISTENT', { reads: 2, newest: 'w2 MET' });
// `maxAge` is not applied to the stored checkpoint.
await add('stored-witness-line-is-old', view('n5', 'n5', 'n5-w1-old'), [n5], 'CONSISTENT', { reads: 0, newest: 'stored MET' });
await add('view-is-older', 'n6', [serve('n3', 'w1')], 'CONSISTENT', { newest: 'stored TLOG_POLICY_QUORUM_NOT_MET' });
await add('one-newer-and-one-older-view', 'n5', [serve('n6', 'w1'), serve('n3', 'w2')], 'CONSISTENT', { newest: 'w1 MET' });
await add('larger-tree', 'n5', [serve('n300', 'w1')], 'CONSISTENT', { newest: 'w1 MET' });
await add('stored-size-zero', 'n0', [n5], 'CONSISTENT', { reads: 0, newest: 'w1 MET' });
await add('all-size-zero', 'n0', [serve('n0', 'w1')], 'CONSISTENT', { reads: 0, newest: 'stored TLOG_POLICY_QUORUM_NOT_MET' });
await add('witness-without-prefix', 'n3', [n5], 'CONSISTENT', { newest: 'w1 MET', path: '/monitor/' });
await add('newest-without-quorum', 'n3', [n5, serve('n5', 'w2')], 'CONSISTENT', { newest: 'w1 TLOG_POLICY_QUORUM_NOT_MET', policy: [...base.slice(0, 4), 'group all all w1 w2 w3', 'quorum all'] });
await add('witness-line-at-the-age-limit', 'n3', [view('n5', 'n5', 'n5-w1-last')], 'CONSISTENT', { newest: 'w1 MET' });
await add('view-with-65-lines', 'n3', [{ ...n5, fill: 63 }], 'CONSISTENT', { newest: 'w1 CHECKPOINT_SIGNATURE_LIMIT' });
// Over the byte limit of the policy check and within that of a monitor checkpoint.
await add('view-over-the-policy-byte-limit', 'n3', [{ ...n5, fillOctets: 780000 }], 'CONSISTENT', { newest: 'w1 CHECKPOINT_ENCODING' });
const earlier = ['log <log-old>', 'log <log-new>', 'witness d44 <d44>', 'quorum d44'];
await add('mldsa44-witness-line-and-ed25519-log-line', view('one', 'log-new'), [view('one', 'log-old', 'log-new', 'd44')], 'CONSISTENT',
  { reads: 0, policy: earlier, prefixes: { d44: 'a' }, newest: 'stored TLOG_POLICY_QUORUM_NOT_MET' });

// One address for two witnesses. It gets one request.
const shared = { prefixes: { w1: 'a', w2: 'a' } };
await add('two-witnesses-at-one-address', 'n3', [serve('n5', 'w1', 'w2')], 'CONSISTENT', { ...shared, results: ['VALID', 'VALID'], newest: 'w1 MET' });
await add('one-address-with-the-line-of-one-witness', 'n3', [n5], 'INCOMPLETE', { ...shared, results: ['VALID', 'MONITOR_WITNESS_SIGNATURE'] });

// Forks.
await add('views-fork-from-each-other', 'n3', [n5, b6], 'INCONSISTENT', { evidence: ['w1 w2'], reads: 2 });
await add('view-forks-from-stored', 'n3', [serve('a5', 'w1')], 'INCONSISTENT', { evidence: ['stored w1'] });
// Only the next larger checkpoint of the other tree is evidence. The largest one agrees with it.
await add('two-views-of-one-tree-fork-from-stored', 'n3', [serve('a5', 'w1'), serve('a6', 'w2')], 'INCONSISTENT', { evidence: ['stored w1'], reads: 2 });
await add('smaller-view-forks-from-stored', 'n6', [serve('a5', 'w1')], 'INCONSISTENT', { evidence: ['w1 stored'] });
await add('fork-at-the-stored-size', 'n5', [serve('a5', 'w1')], 'INCONSISTENT', { evidence: ['stored w1'], reads: 0 });
await add('three-views-of-one-size-with-two-roots', 'n3', [n5, serve('b5', 'w2'), serve('n5', 'w3')], 'INCONSISTENT', { evidence: ['w1 w2'], reads: 2 });
await add('larger-trees-fork-at-one-size', 'n3', [serve('n300', 'w1'), serve('b300', 'w2')], 'INCONSISTENT', { evidence: ['w1 w2'] });
await add('three-roots-for-one-size', 'n5', [serve('a5', 'w1'), serve('b5', 'w2')], 'INCONSISTENT', { evidence: ['stored w1', 'stored w2'], reads: 0 });
await add('each-side-of-the-evidence-has-65-lines', 'n3', [{ ...n5, fill: 63 }, { ...b6, fill: 63 }], 'INCONSISTENT', { evidence: ['w1 w2'] });
await add('view-of-size-zero-with-other-root', 'n3', [serve('n0-bad', 'w1')], 'INCONSISTENT', { evidence: ['w1 stored'], reads: 0 });
await add('stored-size-zero-with-other-root', 'n0-bad', [n5], 'INCONSISTENT', { evidence: ['stored w1'], reads: 0 });
await add('fork-with-extension-line', 'n3', [view('a5-extension', 'a5-extension')], 'INCONSISTENT', { evidence: ['stored w1'], results: ['MONITOR_LOG_SIGNATURE'] });
await add('fork-with-future-log-timestamp', 'n3', [view('a5', 'a5-future')], 'INCONSISTENT', { evidence: ['stored w1'], results: ['MONITOR_LOG_SIGNATURE'] });
await add('fork-with-damaged-second-log-line', 'n3', [{ checkpoint: 'a5', lines: ['a5', 'a5-log2-damaged', 'a5-w1'] }], 'INCONSISTENT',
  { evidence: ['stored w1'], results: ['MONITOR_LOG_SIGNATURE'], policy: ['log <log>', 'log <log2>', ...base.slice(1)] });

// A bad witness line. The view takes part, but it does not show what the witness holds.
for (const [id, name, code] of [['old', 'stale', 'MONITOR_STALE'], ['damaged', 'damaged', 'MONITOR_WITNESS_SIGNATURE']]) {
  await add(`witness-line-is-${name}`, 'n3', [view('n5', 'n5', `n5-w1-${id}`)], 'INCOMPLETE', { results: [code] });
  await add(`fork-with-${name}-witness-line`, 'n3', [view('a5', 'a5', `a5-w1-${id}`)], 'INCONSISTENT', { results: [code], evidence: ['stored w1'] });
}
await add('views-fork-and-one-witness-line-is-stale', 'n3', [view('n5', 'n5', 'n5-w1-old'), b6], 'INCONSISTENT', { results: ['MONITOR_STALE'], evidence: ['w1 w2'] });
await add('witness-line-is-missing', 'n3', [view('n5', 'n5')], 'INCOMPLETE', { results: ['MONITOR_WITNESS_SIGNATURE'] });
await add('witness-line-is-of-other-witness', 'n3', [serve('n5', 'w2')], 'INCOMPLETE', { results: ['MONITOR_WITNESS_SIGNATURE'] });
await add('witness-line-is-in-the-future', 'n3', [view('n5', 'n5', 'n5-w1-future')], 'INCOMPLETE', { results: ['MONITOR_WITNESS_TIME'] });
await add('witness-line-has-timestamp-zero', 'n3', [view('n5', 'n5', 'n5-w1-zero')], 'INCOMPLETE', { results: ['MONITOR_WITNESS_TIME'] });

// No view.
const gone = { status: 404 };
await add('one-witness-answers-404', 'n3', [n5, gone], 'INCOMPLETE', { results: ['VALID', 'WITNESS_NO_CHECKPOINT'] });
await add('all-witnesses-answer-404', 'n3', [gone, gone, gone], 'INCOMPLETE', { results: Array(3).fill('WITNESS_NO_CHECKPOINT'), reads: 0 });
await add('fork-and-one-witness-answers-404', 'n3', [gone, serve('a5', 'w2')], 'INCONSISTENT', { results: ['WITNESS_NO_CHECKPOINT'], evidence: ['stored w2'] });
for (const [id, reply, code, other] of [
  ['status-500', { status: 500 }, 'MONITOR_HTTP_STATUS'],
  ['redirect-is-not-followed', { status: 302, location: 'b' }, 'MONITOR_HTTP_STATUS', b6],
  ['connection-closes', { close: true }, 'WITNESS_NETWORK'],
  ['body-ends-early', { ...n5, cut: true }, 'WITNESS_NETWORK'],
  ['body-over-the-limit', { length: 1055019 }, 'MONITOR_RESPONSE'],
  ['body-is-empty', { length: 0 }, 'MONITOR_RESPONSE'],
  ['body-is-not-utf-8', { bodyHex: 'ff0a' }, 'MONITOR_RESPONSE'],
  ['view-with-66-lines', { ...n5, fill: 64 }, 'MONITOR_RESPONSE'],
  ['view-of-other-origin', view('other5', 'other5'), 'MONITOR_ORIGIN'],
  ['log-line-is-damaged', { checkpoint: 'n5', lines: ['n5-damaged', 'n5-w1'] }, 'MONITOR_LOG_SIGNATURE'],
]) await add(id, 'n3', other ? [reply, n6] : [reply], 'INCOMPLETE', { results: [code] });

// Tile faults. A checkpoint whose tiles fail is still compared with the larger ones.
await add('middle-tiles-fail-and-ends-fork', 'n3', [serve('b5', 'w1'), serve('a6', 'w2')], 'INCONSISTENT',
  { tiles: { w1: 'flip' }, evidence: ['stored w2', 'w1 w2'], unverified: ['w1 TLOG_TILES_ROOT'], reads: 2 });
await add('middle-tiles-fail-and-ends-agree', 'n3', [n5, n6], 'INCOMPLETE', { tiles: { w1: 'absent' }, unverified: ['w1 TLOG_TILES_LENGTH'], reads: 2 });
await add('largest-tiles-fail', 'n3', [n5, n6], 'INCOMPLETE', { tiles: { w2: 'fails' }, unverified: ['w2 CHECKPOINT_FOLLOW_TILE'], reads: 2 });
await add('a-failed-read-is-not-repeated', 'n3', [n5, n6], 'INCOMPLETE', { tiles: { w1: 'fails', w2: 'fails' }, unverified: ['w1 CHECKPOINT_FOLLOW_TILE', 'w2 CHECKPOINT_FOLLOW_TILE'], reads: 2 });
await add('one-of-two-trees-has-no-tiles', 'n3', [serve('n300', 'w1'), serve('b300', 'w2')], 'INCONSISTENT',
  { tiles: { w1: 'absent' }, evidence: ['w1 w2'], unverified: ['w1 TLOG_TILES_LENGTH'] });

// The signal ends the requests that are still open.
const silent = { silent: true }, open = ['VALID', 'WITNESS_ABORTED', 'WITNESS_ABORTED'];
await add('signal-after-one-view', 'n3', [n5, silent, silent], 'INCOMPLETE', { abortAfterResponses: 1, results: open });
await add('signal-after-one-view-that-forks', 'n3', [serve('a5', 'w1'), silent, silent], 'INCONSISTENT', { abortAfterResponses: 1, results: open, evidence: ['stored w1'] });
await add('signal-before-the-start', 'n3', [n5], 'INCOMPLETE', { abort: 'start', results: ['WITNESS_ABORTED'], reads: 0 });

// The stored checkpoint is the caller's own, so its fault is an error before any request.
await add('stored-log-line-is-damaged', view('n5', 'n5-damaged'), [n5], 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', { reads: 0 });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-views.json', import.meta.url), text);
console.log('witness views vectors', vector.cases.length, sha(text));
