// Freeze collections of subtree signatures from the witnesses of a tlog-policy file, and
// offline checks of such signatures. The ML-DSA-44 lines and signature are stored in an
// earlier vector. New signatures are ML-DSA-87 only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha, treeOf } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { checkOffline, runCollect } from '../reference/subtree-collect-fixtures.mjs';
import { requiredTiles, subtreeProofFromTiles } from '../reference/tlog-tiles.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const at = 1700000100, origin = 'log.example/subtrees', sourcePath = 'vectors/mldsa44-verify-only.json', source44 = JSON.parse(read(sourcePath));
const vector = {
  schemaVersion: 1,
  scope: 'Subtree signatures from the witnesses of a tlog-policy file, and an offline check of them',
  source: { signSubtree: 'c2spWitness', cosigners: 'c2spMtcTlog', policy: 'c2spPolicy', tiles: 'c2spTiles', cosignature: 'c2spCosignature' },
  sourceVectors: { [sourcePath]: sha(read(sourcePath)) },
  at, maxFutureSkew: 30, recordPrefixAscii: 'certconcord-subtree-collect-', checkpoints: {}, keys: {}, lines: {}, signatures: {}, cases: [], offlineCases: [],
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
// A second key of the first witness.
addKey('w1-new', 'witness', 'witness.example/w1');

const signed = (key, context) => sign(null, subtreeInput({ name: vector.keys[key].name, ...context }), { key: pairs[key].privateKey, context: Buffer.alloc(0) });
const line = (id, key, checkpoint, timestamp = at, damage = false) => {
  const { name, role } = vector.keys[key], target = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = signed(key, { origin: target.origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(timestamp) });
  if (damage) signature[100] ^= 1;
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[id] = { key, checkpoint, timestamp: String(timestamp), ...(damage && { damaged: true }), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
};
const checkpoint = (id, tree, { extension, name = origin, key = 'log' } = {}) => {
  vector.checkpoints[id] = { origin: name, size: tree.size, tree };
  vector.checkpoints[id].rootHex = treeOf(vector, id).root.toString('hex');
  if (extension) vector.checkpoints[id].extension = extension;
  if (key) line(id, key, id);
};
const records = (size, changed) => ({ kind: 'records', size: String(size), ...(changed && { changed }) });
checkpoint('n13', records(13));
checkpoint('n300', records(300));
checkpoint('f13', records(13, { 9: 'certconcord-subtree-collect-other-9' }));
checkpoint('x13', records(13), { extension: 'extension' });
checkpoint('other13', records(13), { name: 'log.example/other', key: 'other' });
checkpoint('e63', { kind: 'equal', size: String(2n ** 63n) });
checkpoint('e64', { kind: 'equal', size: String(2n ** 63n + 1n) });
for (const id of ['w1', 'w2', 'w3', 'w1-new']) line(`n13-${id}`, id, 'n13');
for (const id of ['n300', 'x13', 'e63', 'e64']) line(`${id}-w1`, 'w1', id);
line('n13-log2-damaged', 'log2', 'n13', at, true);
line('n13-other', 'other', 'n13');
line('n13-log-future', 'log', 'n13', at + 31);
line('n13-w1-damaged', 'w1', 'n13', at, true);
line('n13-w1-zero', 'w1', 'n13', 0);
line('n13-w1-future', 'w1', 'n13', at + 31);

// The stored ML-DSA-44 log line, witness line and subtree signature.
for (const [id, role, name] of [['log44', 'log', source44.origin], ['witness44', 'witness', source44.witnessName]])
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-44', spkiHex: source44.keys[id].spkiHex };
checkpoint('one', records(1, { 0: source44.leafAscii }), { name: source44.origin, key: null });
assert.equal(vector.checkpoints.one.rootHex, source44.rootHex);
const [text44, witnessText44] = Buffer.from(source44.wires['monitor-log44-witness44'].utf8Hex, 'hex').toString().split('\n\n')[1].split(/(?<=\n)/);
vector.lines.one = { key: 'log44', checkpoint: 'one', timestamp: String(source44.logTimestamp), text: text44 };
vector.lines['one-witness44'] = { key: 'witness44', checkpoint: 'one', timestamp: String(source44.witnessTimestamp), text: witnessText44 };
vector.signatures['witness44-0-1'] = { key: 'witness44', checkpoint: 'one', start: '0', end: '1', base64: Buffer.from(source44.wires['response-witness44'].utf8Hex, 'hex').toString().trim() };

const subtreeOf = (id, start, end) => {
  const { size, rootHex } = vector.checkpoints[id], tree = treeOf(vector, id);
  const files = new Map(requiredTiles(BigInt(size), BigInt(start), BigInt(end)).map(({ path }) => [path, tree.read(path)]));
  return subtreeProofFromTiles({ size: BigInt(size), root: Buffer.from(rootHex, 'hex') }, BigInt(start), BigInt(end), files);
};
// `<key>-<start>-<end>` signs that range of n13. Other names give the difference.
const signature = (id, key, checkpoint, start, end, { damage = false, short = false } = {}) => {
  let value = signed(key, { origin: vector.checkpoints[checkpoint].origin, start: BigInt(start), end: BigInt(end), root: subtreeOf(checkpoint, start, end).root, timestamp: 0n });
  if (damage) value[100] ^= 1;
  if (short) value = value.subarray(1);
  vector.signatures[id] = { key, checkpoint, start: String(start), end: String(end), ...(damage && { damaged: true }), ...(short && { short: true }), base64: value.toString('base64') };
};
for (const id of ['w1', 'w2', 'w3', 'w1-new']) signature(`${id}-8-13`, id, 'n13', 8, 13);
for (const [start, end] of [[0, 13], [0, 8], [4, 5]]) signature(`w1-${start}-${end}`, 'w1', 'n13', start, end);
signature('w1-large', 'w1', 'n300', 256, 300);
signature('w1-63-hashes', 'w1', 'e63', 0, 1);
signature('w1-other-origin', 'w1', 'other13', 8, 13);
signature('w1-other-tree', 'w1', 'f13', 8, 13);
signature('w1-damaged', 'w1', 'n13', 8, 13, { damage: true });
signature('w1-short', 'w1', 'n13', 8, 13, { short: true });

const log = 'log <log>', one = [log, 'witness w1 <w1> <url:a>', 'quorum w1'];
const three = threshold => [log, 'witness w1 <w1> <url:a>', 'witness w2 <w2> <url:b>', 'witness w3 <w3> <url:c>', `group g ${threshold} w1 w2 w3`, 'quorum g'];
const own = id => ({ [id]: { signature: `${id}-8-13` } });
const all = { a: own('w1'), b: own('w2'), c: own('w3') };
const note = (...lines) => ({ checkpoint: 'n13', lines: ['n13', ...lines] });
const each = note('n13-w1', 'n13-w2', 'n13-w3');
const add = async (id, expected, { quorum = [true, false], results = ['SIGNED'], posts, reads, start = 8, end = 13, ...extra } = {}) => {
  const definition = { id: 'subtree-collect-' + id, note: note('n13-w1'), policy: one, servers: { a: own('w1') }, start: String(start), end: String(end), ...extra };
  const { outcome } = await runCollect(vector, definition), context = `${id} ${JSON.stringify(outcome)}`;
  assert.equal(outcome.expected, expected, context);
  if (expected === 'COLLECTED') {
    assert.deepEqual([outcome.quorumMet, outcome.quorumNone], quorum, context);
    assert.deepEqual(outcome.witnesses.map(({ result }) => result), results, context);
  }
  const sent = Object.values(outcome.requests).flatMap(server => Object.values(server)).flat().length;
  assert.equal(sent, posts ?? (expected === 'COLLECTED' ? Object.values(definition.servers).flatMap(Object.keys).length : 0), context);
  if (reads !== undefined) assert.equal(outcome.tileReads.length, reads, context);
  vector.cases.push({ ...definition, ...outcome });
};

// Ranges.
await add('three-witnesses', 'COLLECTED', { note: each, policy: three('all'), servers: all, results: ['SIGNED', 'SIGNED', 'SIGNED'], reads: 1 });
await add('whole-tree-has-an-empty-proof', 'COLLECTED', { start: 0, servers: { a: { w1: { signature: 'w1-0-13' } } }, reads: 0 });
await add('range-from-zero', 'COLLECTED', { start: 0, end: 8, servers: { a: { w1: { signature: 'w1-0-8' } } } });
await add('one-entry', 'COLLECTED', { start: 4, end: 5, servers: { a: { w1: { signature: 'w1-4-5' } } } });
await add('partial-tile-of-a-larger-tree', 'COLLECTED', { note: { checkpoint: 'n300', lines: ['n300', 'n300-w1'] }, start: 256, end: 300, servers: { a: { w1: { signature: 'w1-large' } } } });
await add('proof-of-63-hashes', 'COLLECTED', { note: { checkpoint: 'e63', lines: ['e63', 'e63-w1'] }, start: 0, end: 1, servers: { a: { w1: { signature: 'w1-63-hashes' } } } });
await add('proof-of-64-hashes', 'SUBTREE_COLLECT_PROOF_LIMIT', { note: { checkpoint: 'e64', lines: ['e64', 'e64-w1'] }, start: 0, end: 1 });
for (const [id, start, end] of [['range-is-not-aligned', 2, 5], ['range-ends-after-the-checkpoint', 8, 14], ['range-ends-before-it-starts', 8, 4]])
  await add(id, 'TLOG_TILES_RANGE', { start, end, reads: 0 });

// The checkpoint.
const logFault = 'SUBTREE_COLLECT_LOG_SIGNATURE';
await add('no-log-line', logFault, { note: { checkpoint: 'n13', lines: ['n13-w1'] }, reads: 0 });
await add('log-line-is-in-the-future', logFault, { note: { checkpoint: 'n13', lines: ['n13-log-future', 'n13-w1'] }, reads: 0 });
await add('second-log-line-is-damaged', logFault, { note: note('n13-log2-damaged', 'n13-w1'), policy: ['log <log2>', ...one], reads: 0 });
await add('log-is-not-listed', logFault, { policy: ['log <other>', ...one.slice(1)], reads: 0 });
// The key of another listed log signs this checkpoint, with a signature that verifies.
await add('log-line-is-of-another-listed-log', logFault, { note: { checkpoint: 'n13', lines: ['n13-other', 'n13-w1'] }, policy: ['log <other>', ...one], reads: 0 });
await add('line-of-an-unlisted-log-is-ignored', 'COLLECTED', { note: note('n13-log2-damaged', 'n13-w1') });
await add('checkpoint-has-an-extension-line', 'SUBTREE_CHECKPOINT_EXTENSIONS', { note: { checkpoint: 'x13', lines: ['x13', 'x13-w1'] }, reads: 0 });

// Tiles and the signal before the first request.
for (const [tile, code] of [['fails', 'SUBTREE_COLLECT_TILE'], ['absent', 'TLOG_TILES_LENGTH'], ['flip', 'TLOG_TILES_ROOT'], ['open', 'SUBTREE_COLLECT_ABORTED']])
  await add(`tile-${tile}`, code, { tile, reads: 1 });
await add('signal-before-the-start', 'SUBTREE_COLLECT_ABORTED', { abort: 'start' });

// Lines of the witnesses. A key without a usable line gets no request.
const lone = (code, extra) => ({ quorum: [false, false], results: [code], ...extra });
await add('no-line-of-the-witness', 'COLLECTED', lone('WITNESS_NO_LINE', { note: note('n13-w2'), posts: 0 }));
await add('witness-line-is-damaged', 'COLLECTED', lone('CHECKPOINT_SIGNATURE', { note: note('n13-w1-damaged'), posts: 0 }));
await add('witness-line-has-timestamp-zero', 'COLLECTED', lone('CHECKPOINT_TIMESTAMP_ZERO', { note: note('n13-w1-zero'), posts: 0 }));
await add('witness-line-is-in-the-future', 'COLLECTED', lone('CHECKPOINT_FUTURE', { note: note('n13-w1-future'), posts: 0 }));
await add('witness-line-is-in-time-after-the-tiles-are-read', 'COLLECTED', { note: note('n13-w1-future'), asks: { w1: 'n13-w1-future' }, later: at + 1 });
await add('policy-has-no-url', 'COLLECTED', lone('WITNESS_NO_URL', { policy: [log, 'witness w1 <w1>', 'quorum w1'], posts: 0 }));
await add('url-is-not-usable', 'COLLECTED', lone('WITNESS_URL', { policy: [log, 'witness w1 <w1> ftp://witness.example/', 'quorum w1'], posts: 0 }));

// Responses.
for (const [id, reply, code] of [
  ['status-404', { status: 404 }, 'SUBTREE_HTTP_STATUS'], ['status-422', { status: 422 }, 'SUBTREE_HTTP_STATUS'],
  ['connection-closes', { close: true }, 'WITNESS_NETWORK'],
  ['response-over-the-limit', { length: 8193 }, 'SUBTREE_HTTP_BODY_LIMIT'], ['response-is-empty', { text: '' }, 'SUBTREE_RESPONSE_ENCODING'],
  ['signature-is-damaged', { signature: 'w1-damaged' }, 'SUBTREE_SIGNATURE'], ['signature-is-short', { signature: 'w1-short' }, 'SUBTREE_SIGNATURE_LENGTH'],
  ['signature-of-other-range', { signature: 'w1-0-8' }, 'SUBTREE_SIGNATURE'], ['signature-of-other-origin', { signature: 'w1-other-origin' }, 'SUBTREE_SIGNATURE'],
  ['signature-of-other-tree', { signature: 'w1-other-tree' }, 'SUBTREE_SIGNATURE'], ['signature-of-other-witness', { signature: 'w2-8-13' }, 'SUBTREE_SIGNATURE'],
  ['response-is-the-checkpoint-line', { line: 'n13-w1' }, 'SUBTREE_RESPONSE_ENCODING'],
]) await add(id, 'COLLECTED', lone(code, { servers: { a: { w1: reply } } }));
// For the whole tree, the checkpoint signature differs from a subtree signature only by its time.
await add('response-is-the-checkpoint-signature', 'COLLECTED', lone('SUBTREE_SIGNATURE', { start: 0, servers: { a: { w1: { lineOctets: { line: 'n13-w1', from: 12 } } } } }));
await add('response-is-the-checkpoint-signature-with-its-time', 'COLLECTED', lone('SUBTREE_SIGNATURE_LENGTH', { start: 0, servers: { a: { w1: { lineOctets: { line: 'n13-w1', from: 4 } } } } }));
await add('redirect-is-not-followed', 'COLLECTED', lone('SUBTREE_HTTP_STATUS', { servers: { a: { w1: { status: 307, location: 'b' } }, b: own('w1') }, posts: 1 }));

// Several witnesses and the quorum.
const two = ['SIGNED', 'SUBTREE_HTTP_STATUS', 'SIGNED'], oneFails = { ...all, b: { w2: { status: 500 } } };
await add('two-of-three-meet-the-quorum', 'COLLECTED', { note: each, policy: three(2), servers: oneFails, results: two });
await add('two-of-three-do-not-meet-the-quorum', 'COLLECTED', { note: each, policy: three('all'), servers: oneFails, results: two, quorum: [false, false] });
await add('quorum-none', 'COLLECTED', { policy: [...one.slice(0, 2), 'quorum none'], servers: { a: { w1: { status: 404 } } }, results: ['SUBTREE_HTTP_STATUS'], quorum: [true, true] });
const both = [log, 'witness w1 <w1> <url:a>', 'witness w1-new <w1-new> <url:a>', 'witness w2 <w2> <url:b>', 'group w1-any any w1 w1-new', 'group g all w1-any w2', 'quorum g'];
const bothNote = note('n13-w1', 'n13-w1-new', 'n13-w2');
await add('two-keys-at-one-address', 'COLLECTED', { note: bothNote, policy: both, servers: { a: { ...own('w1'), ...own('w1-new') }, b: own('w2') }, results: ['SIGNED', 'SIGNED', 'SIGNED'] });
await add('one-of-two-keys-at-one-address-gets-403', 'COLLECTED', { note: bothNote, policy: both, servers: { a: { w1: { status: 403 }, ...own('w1-new') }, b: own('w2') }, results: ['SUBTREE_HTTP_STATUS', 'SIGNED', 'SIGNED'] });
await add('two-keys-of-one-witness-are-one-member', 'COLLECTED', { note: bothNote, policy: both, servers: { a: { ...own('w1'), ...own('w1-new') }, b: { w2: { status: 500 } } }, results: ['SIGNED', 'SIGNED', 'SUBTREE_HTTP_STATUS'], quorum: [false, false] });
await add('signal-after-one-response', 'COLLECTED', { note: note('n13-w1', 'n13-w2'), policy: three('any'), servers: { a: { w1: { signature: 'w1-8-13', thenAbort: true } }, b: { w2: { silent: true } }, c: {} },
  results: ['SIGNED', 'WITNESS_ABORTED', 'WITNESS_NO_LINE'] });
await add('mldsa44-witness', 'COLLECTED', { note: { checkpoint: 'one', lines: ['one', 'one-witness44'] }, policy: ['log <log44>', 'witness w <witness44> <url:a>', 'quorum w'], start: 0, end: 1,
  servers: { a: { witness44: { signature: 'witness44-0-1' } } } });

// Offline checks.
const range = (id, start, end) => ({ origin: vector.checkpoints[id].origin, start: String(start), end: String(end), rootHex: subtreeOf(id, start, end).root.toString('hex') });
const given = (...ids) => ids.map(id => typeof id === 'string' ? { key: id, signature: `${id}-8-13` } : { key: id[0], signature: id[1] });
const offline = (id, expected, signatures, { quorum = [true, false], counted, notListed = 0, subtree = range('n13', 8, 13), policy = three(2) } = {}) => {
  const definition = { id: 'subtree-collect-offline-' + id, subtree, signatures, policy }, outcome = checkOffline(vector, definition), context = `${id} ${JSON.stringify(outcome)}`;
  assert.equal(outcome.expected, expected, context);
  if (expected === 'VERIFIED') assert.deepEqual([outcome.quorumMet, outcome.quorumNone, outcome.counted, outcome.notListed.length], [...quorum, counted, notListed], context);
  vector.offlineCases.push({ ...definition, ...outcome });
};
offline('quorum-met', 'VERIFIED', given('w3', 'w1'), { counted: ['w1', 'w3'] });
offline('quorum-not-met', 'VERIFIED', given('w1'), { counted: ['w1'], quorum: [false, false] });
offline('no-signature', 'VERIFIED', [], { counted: [], quorum: [false, false] });
offline('quorum-none', 'VERIFIED', [], { counted: [], quorum: [true, true], policy: [log, 'quorum none'] });
offline('repeated-key', 'SUBTREE_SIGNATURES_DUPLICATE', given('w1', 'w1'));
offline('repeated-unlisted-key', 'SUBTREE_SIGNATURES_DUPLICATE', given('w1', 'w1-new', 'w1-new'));
offline('unlisted-key', 'VERIFIED', given('w1', 'w1-new'), { counted: ['w1'], notListed: 1, quorum: [false, false] });
offline('unlisted-key-with-damaged-signature', 'VERIFIED', given('w2', 'w3', ['w1-new', 'w1-damaged']), { counted: ['w2', 'w3'], notListed: 1 });
offline('two-keys-of-one-witness-are-one-member', 'VERIFIED', given('w1', 'w1-new'), { counted: ['w1', 'w1-new'], quorum: [false, false], policy: both });
offline('unlisted-origin', 'SUBTREE_SIGNATURES_ORIGIN', given(['w1', 'w1-other-origin']), { subtree: range('other13', 8, 13) });
offline('damaged-signature', 'SUBTREE_SIGNATURE', given('w2', 'w3', ['w1', 'w1-damaged']));
offline('short-signature', 'SUBTREE_SIGNATURE', given(['w1', 'w1-short']));
offline('signature-of-other-key', 'SUBTREE_SIGNATURE', given(['w1', 'w2-8-13']));
offline('other-range', 'SUBTREE_SIGNATURE', given('w1'), { subtree: { ...range('n13', 8, 13), end: '12' } });
offline('other-root', 'SUBTREE_SIGNATURE', given('w1'), { subtree: range('f13', 8, 13) });
offline('range-is-not-aligned', 'SUBTREE_CONTEXT', given('w1'), { subtree: { ...range('n13', 8, 13), start: '2' } });
offline('mldsa44-witness', 'VERIFIED', given(['witness44', 'witness44-0-1']), { counted: ['w'], subtree: range('one', 0, 1), policy: ['log <log44>', 'witness w <witness44>', 'quorum w'] });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/subtree-collect.json', import.meta.url), text);
console.log('subtree collect vectors', vector.cases.length, vector.offlineCases.length, sha(text));
