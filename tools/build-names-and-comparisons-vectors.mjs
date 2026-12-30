// Freeze calls with names that differ under one key ID, with inputs on the other side of a
// comparison, and with records of a store that have a wrong form. The signatures are new
// ML-DSA-87 signatures, and their private keys are not kept. The lines of Ed25519 and
// ML-DSA-44 keys come from the merged vectors.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { lineOf, noteOf, runCase, source, sourceVectors, treeOf } from '../reference/names-and-comparisons-fixtures.mjs';

const at = 1700000100, L = source.origin;
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map(part => Buffer.from(part)))).digest();
const vector = {
  schemaVersion: 1,
  scope: 'Names that differ under one key ID, both sides of comparisons, and the form of stored records',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors, at,
  checkpoints: {
    one: { origin: L, size: '1', rootHex: source.rootHex },
    empty: { origin: L, size: '0', rootHex: sha256().toString('hex') },
    two: { origin: L, size: '2', rootHex: sha256([1], Buffer.from(source.rootHex, 'hex'), sha256([0], [0])).toString('hex') },
  },
  keys: {}, verifierKeys: {}, lines: {}, signatures: [], cases: [],
};
// Trees with known entries. Two of them are in logs with an origin before and after L.
const tree = (id, origin, entries) => { vector.checkpoints[id] = { origin, size: String(entries.length), rootHex: treeOf(entries.map(entry => Buffer.from(entry))).root.toString('hex'), entries }; };
tree('first', L, ['a']);
tree('second', L, ['a', 'b']);
tree('other-first', L, ['x']);
tree('other-second', L, ['x', 'b']);
tree('smaller', 'a.example/log', ['x']);
tree('larger', 'z.example/log', ['x']);
vector.checkpoints['wrong-empty'] = { origin: L, size: '0', rootHex: vector.checkpoints.first.rootHex };
const pairs = {}, ids = {};
const logKeyType = Buffer.from(source.vkeys['log-87'].split('+').slice(2).join('+'), 'base64').subarray(0, -2592);
for (const [id, name, keyID] of [['witness', 'witness.example/new', mlDsa87KeyID], ['log', L, mlDsa87C2spKeyID], ['log-smaller', 'a.example/log', mlDsa87C2spKeyID], ['log-larger', 'z.example/log', mlDsa87C2spKeyID]]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  ids[id] = keyID(name, pairs[id].publicKey);
  vector.keys[id] = { name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
  vector.verifierKeys[id] = `${name}+${ids[id].toString('hex')}+${Buffer.concat([logKeyType, Buffer.from(vector.keys[id].spkiHex, 'hex').subarray(-2592)]).toString('base64')}`;
}
const signed = (key, input) => sign(null, input, { key: pairs[key].privateKey, context: Buffer.alloc(0) });
const u64 = value => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(value)); return bytes; };
function record(key, input) {
  const inputSha256 = sha256(input).toString('hex'), found = vector.signatures.find(item => item.key === key && item.inputSha256 === inputSha256);
  if (found) return Buffer.from(found.base64, 'base64');
  const bytes = signed(key, input);
  vector.signatures.push({ key, inputSha256, base64: bytes.toString('base64') });
  return bytes;
}
function store(id, key, checkpoint, time = at) {
  const { name } = vector.keys[key], { origin, size, rootHex } = vector.checkpoints[checkpoint];
  const signature = signed(key, subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(time) }));
  vector.lines[id] = `\u2014 ${name} ${Buffer.concat([ids[key], u64(time), signature]).toString('base64')}\n`;
}
store('log-two', 'log', 'two');
// The line that the witness adds to checkpoint one at the time of the cases.
store('witness-one', 'witness', 'one');
store('witness-two', 'witness', 'two');
store('witness-two-later', 'witness', 'two', at + 100);
for (const checkpoint of ['first', 'second', 'other-first', 'other-second', 'wrong-empty']) {
  store(`log-${checkpoint}`, 'log', checkpoint);
  if (checkpoint !== 'other-second') store(`witness-${checkpoint}`, 'witness', checkpoint);
}
for (const side of ['smaller', 'larger']) {
  store(`log-${side}`, `log-${side}`, side);
  store(`log-${side}-on-one`, `log-${side}`, 'one');
  store(`witness-${side}`, 'witness', side);
}
for (const [id, checkpoint] of [['witness-one', 'one'], ['witness-two', 'two']]) {
  const { origin, size, rootHex } = vector.checkpoints[checkpoint], input = subtreeInput({ name: vector.keys.witness.name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(at) });
  vector.signatures.push({ key: 'witness', inputSha256: sha256(input).toString('hex'), base64: Buffer.from(vector.lines[id].trimEnd().split(' ')[2], 'base64').subarray(12).toString('base64') });
}

const inputs = {};
const add = (id, call, input) => { assert(!Object.hasOwn(inputs, id), id); inputs[id] = { call, ...input }; };
const note = { checkpoint: 'one', lines: ['ed25519-none'] }, ed = { ...note, logKey: 'log-ed' };
const newKeys = ['log <log>', 'witness a <witness>', 'quorum none'];

// The name in a signature line is not signed. Each other name is once before and once after
// the name of the key in the order of strings.
const others = { smaller: 'extension.example/a', larger: 'extension.example/z' };
const logs = { ed25519: ['log-ed', 'ed25519-none'], mldsa44: ['log-44', 'mldsa44-valid'], mldsa87: ['log-87', 'mldsa87-valid'] };
const entries = { text: 'processAddCheckpoint', bytes: 'processAddCheckpointBytes', commit: 'commitAddCheckpoint' };
for (const [side, name] of Object.entries(others)) {
  for (const [algorithm, [logKey, line]] of Object.entries(logs)) {
    const input = { checkpoint: 'one', logKey }, renamed = { line, name };
    for (const [entry, call] of Object.entries(entries)) add(`log-name-${side}-${algorithm}-${entry}`, call, { ...input, lines: [renamed] });
    add(`log-name-${side}-${algorithm}-and-own-line`, 'processAddCheckpoint', { ...input, lines: [renamed, line] });
    add(`log-name-${side}-${algorithm}-broken-and-own-line`, 'processAddCheckpoint', { ...input, lines: [{ ...renamed, broken: true }, line] });
  }
  const line = 'ed25519-none', renamed = { line, name }, log = 'log <log-ed>', input = { checkpoint: 'one', lines: [renamed] };
  add(`log-name-${side}-monitor-client`, 'getMonitorCheckpoint', { ...input, lines: [renamed, 'a87'], logKey: 'log-ed', witness: 'a87' });
  add(`log-name-${side}-tlog-policy`, 'verifyCheckpointPolicy', { ...input, policy: [log, 'quorum none'] });
  add(`log-name-${side}-subtree-collect`, 'collectSubtreeSignatures', { ...input, end: 1, policy: [log, 'quorum none'] });
  add(`log-name-${side}-witness-collect`, 'collectWitnessLines', { ...input, lines: [renamed, line], policy: [log, 'witness a <a87> <url>', 'quorum a'], reply: ['a87'] });
  add(`log-name-${side}-witness-views`, 'compareWitnessViews', { ...input, lines: [line], policy: [log, 'witness a <a87>', 'quorum a'], prefix: 'a',
    view: { checkpoint: 'one', lines: [{ ...renamed, broken: true }, line, 'a87'] } });
}
// An Ed25519 line has no time, so only the entry itself checks the type of the time.
for (const [id, value] of Object.entries({ '2-53': { number: '9007199254740992' }, '2-63': { number: '9223372036854775808' }, string: String(at), bigint: { bigint: String(at) } }))
  add(`log-ed25519-at-${id}`, 'processAddCheckpoint', { checkpoint: 'one', logKey: 'log-ed', lines: ['ed25519-none'], at: value });
// The second read of commitThenSign has the new root and time and a size that is one smaller.
add('sign-then-read-smaller-size', 'commitThenSign', { checkpoint: 'two', logKey: 'log', lines: ['log-two'], reads: [null, { checkpoint: 'two', size: '1', timestamp: at }] });
add('sign-then-read-same-size', 'commitThenSign', { checkpoint: 'two', logKey: 'log', lines: ['log-two'], reads: [null, { checkpoint: 'two', timestamp: at }] });

// The limits of attempts, and the errors of the settings.
for (const [entry, call] of Object.entries({ commit: 'commitAddCheckpoint', sign: 'commitThenSign' })) for (const attempts of [16, 17])
  add(`${entry}-attempts-${attempts}`, call, { ...ed, attempts, ...(entry === 'sign' && { reads: [null, { checkpoint: 'one', timestamp: at }] }) });
add('commit-log-keys-throw', 'commitAddCheckpoint', { ...ed, logKeysError: 'no log keys', countReads: true });
for (const [id, name] of [['log-keys', 'logKeys'], ['latest', 'latest'], ['sign', 'sign']]) add(`text-${id}-not-a-function`, 'processAddCheckpoint', { ...ed, notFunctions: [name] });
for (const signer of ['long', 'short']) add(`signer-${signer}`, 'processAddCheckpoint', { ...ed, signer });

// The form of a stored record. A record that is accepted has a size, so the answer is a 409.
const max = '18446744073709551615', over = '18446744073709551616';
for (const [id, value] of Object.entries({
  'size-minus-1': { checkpoint: 'empty', size: '-1' }, 'size-max': { size: max }, 'size-2-64': { size: over },
  'size-0': { checkpoint: 'empty' }, 'size-0-other-root': { size: '0' },
  'time-0': { timestamp: 0 }, 'time-1': { timestamp: 1 }, 'time-max': { timestamp: max }, 'time-2-64': { timestamp: over }, 'time-number': { timestamp: { number: '10' } },
  'root-31': { rootBytes: 31 }, 'root-33': { rootBytes: 33 }, proxy: { form: 'proxy' }, function: { form: 'function' },
  'origin-smaller': { origin: 'a.example/log' }, 'origin-larger': { origin: 'z.example/log' },
})) add(`record-${id}`, 'commitAddCheckpoint', { ...ed, reads: [{ checkpoint: 'one', timestamp: at, ...value }] });

// The settings and the key items of logSignatureStatus. ML-DSA lines have a time.
const big = { number: '9007199254740992' };
for (const [algorithm, [logKey, line]] of Object.entries(logs).slice(1)) for (const [id, value] of Object.entries({
  'at-2-53': { at: big }, 'at-string': { at: String(at) }, 'at-minus-1': { at: -1 }, 'at-0': { at: 0 }, 'at-0-skew-2-53': { at: 0, maxFutureSkew: big },
  'skew-2-53': { maxFutureSkew: big }, 'skew-string': { maxFutureSkew: '30' }, 'skew-minus-1': { maxFutureSkew: -1 }, 'skew-0': { maxFutureSkew: 0 },
})) add(`log-status-${algorithm}-${id}`, 'logSignatureStatus', { checkpoint: 'one', lines: [line], logKey, ...value });
add('log-status-key-null', 'logSignatureStatus', { ...ed, logKey: null });
add('log-status-name-number', 'logSignatureStatus', { ...ed, name: 7 });
// The public key of RFC 7748 Section 6.1.
add('log-status-x25519', 'logSignatureStatus', { ...ed, spkiHex: '302a300506032b656e0321008520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a' });
add('log-status-key-without-type', 'logSignatureStatus', { ...ed, emptyKey: true });

// Unused bits in the last digit of base64. The other text is after or before the right one.
for (const [side, tail] of [['larger', 'x'], ['smaller', '0']]) add(`response-base64-${side}`, 'postAddCheckpoint', { ...note, witness: 'b87', reply: [{ line: 'b87', tail }] });
for (const [side, text] of [['larger', 'B='], ['smaller', '+=']]) {
  add(`proof-base64-${side}`, 'parseAddCheckpointRequest', { ...note, proof: ['A'.repeat(42) + text] });
  add(`root-base64-${side}`, 'parseCheckpointEnvelope', { ...note, rootText: 'A'.repeat(42) + text });
}
add('proof-base64-right', 'parseAddCheckpointRequest', { ...note, proof: ['A'.repeat(43) + '='] });
add('extension-lone-surrogate', 'parseCheckpointEnvelope', { ...note, extension: '\ud800\n' });
add('proof-header-smaller', 'parseTlogProof', { ...note, header: 'c2sp.org/tlog-proof@v0' });
add('proof-header-larger', 'parseTlogProof', { ...note, header: 'c2sp.org/tlog-proof@v2' });

// A line of a witness key, or of an ML-DSA-87 log key, under another name.
const listed = ['log <log-ed>', 'witness a <a87> <url>', 'quorum a'];
for (const [side, name] of Object.entries({ smaller: 'witness.example/a', larger: 'witness.example/z' })) {
  const a87 = { line: 'a87', name }, own = { line: 'witness-one', name }, first = { line: 'witness-first', name };
  add(`response-name-${side}`, 'postAddCheckpoint', { ...note, reply: [own] });
  add(`response-name-${side}-and-own-line`, 'postAddCheckpoint', { ...note, reply: [own, 'witness-one'] });
  add(`select-name-${side}`, 'selectMlDsa87Key', { names: [name] });
  add(`select-name-${side}-and-own-name`, 'selectMlDsa87Key', { names: [name, 'witness.example/new'] });
  add(`monitor-witness-name-${side}`, 'getMonitorCheckpoint', { ...ed, lines: ['ed25519-none', a87], witness: 'a87' });
  add(`monitor-witness-name-${side}-and-own-line`, 'getMonitorCheckpoint', { ...ed, lines: ['ed25519-none', a87, 'a87'], witness: 'a87' });
  add(`policy-witness-name-${side}`, 'verifyCheckpointPolicy', { checkpoint: 'one', lines: ['ed25519-none', a87], policy: listed });
  add(`subtree-witness-name-${side}`, 'collectSubtreeSignatures', { checkpoint: 'one', lines: ['ed25519-none', a87], policy: listed, end: 1 });
  add(`collect-witness-name-${side}`, 'collectWitnessLines', { checkpoint: 'one', lines: ['ed25519-none', a87], policy: listed, reply: ['a87'] });
  add(`collect-kept-witness-name-${side}`, 'collectWitnessLines', { checkpoint: 'one', lines: ['ed25519-none', a87], policy: listed, reply: ['a87'], keepLines: true });
  add(`publish-witness-name-${side}`, 'publishCheckpoint', { stored: { checkpoint: 'one', lines: ['ed25519-none', 'a87'] }, next: { checkpoint: 'one', lines: ['ed25519-none', a87] }, policy: listed });
  add(`faults-witness-name-${side}`, 'witnessFaults', { stored: { checkpoint: 'first', lines: [first] }, received: { checkpoint: 'second', lines: ['witness-second'] }, proof: [], policy: newKeys });
  add(`restore-witness-name-${side}`, 'checkWitnessState', { notes: [{ checkpoint: 'first', lines: ['log-first', first] }] });
}
for (const [side, name] of Object.entries(others)) {
  const lines = [{ line: 'mldsa87-valid', name }], given = { checkpoint: 'one', lines };
  add(`follow-log-name-${side}`, 'compareCheckpoints', { stored: given, received: given, policy: ['log <log-87>', 'quorum none'] });
  add(`assert-log-name-${side}`, 'assertCheckpointLogSignature', { ...given, line: 'mldsa87-valid' });
}
for (const [algorithm, logKey, line] of [['mldsa87', 'log-87', 'mldsa87-valid'], ['mldsa44', 'log-44', 'mldsa44-valid']]) {
  const given = { checkpoint: 'one', lines: [{ line, octets: 4 }] };
  add(`follow-short-log-line-${algorithm}`, 'compareCheckpoints', { stored: given, received: given, policy: [`log <${logKey}>`, 'quorum none'] });
}

// Another log is listed. Its origin is before or after that of the checkpoint, and its key
// has signed the checkpoint as a cosigner.
for (const side of ['smaller', 'larger']) {
  const other = `log-${side}`, cosigned = { checkpoint: 'one', lines: [`${other}-on-one`] }, only = [`log <${other}>`, 'quorum none'];
  add(`policy-other-log-${side}`, 'verifyCheckpointPolicy', { ...cosigned, policy: only });
  add(`follow-other-log-${side}`, 'compareCheckpoints', { stored: cosigned, received: cosigned, policy: only });
  add(`subtree-other-log-${side}`, 'collectSubtreeSignatures', { ...cosigned, end: 1, policy: only });
  add(`views-other-log-bad-line-${side}`, 'compareWitnessViews', { checkpoint: 'one', lines: ['ed25519-none'], policy: ['log <log-ed>', `log <${other}>`, 'witness a <a87>', 'quorum a'], prefix: 'a',
    view: { checkpoint: 'one', lines: ['ed25519-none', { line: `${other}-on-one`, broken: true }, 'a87'] } });

  // Two checkpoints with different origins, or an origin that is not listed.
  const origin = vector.checkpoints[side].origin, both = ['log <log>', `log <${other}>`, 'witness a <witness>', 'quorum none'];
  const first = { checkpoint: 'first', lines: ['log-first', 'witness-first'] }, elsewhere = { checkpoint: side, lines: [other, `witness-${side}`] };
  add(`follow-origin-${side}`, 'verifyInconsistency', { stored: first, received: elsewhere, proof: [], policy: both });
  add(`faults-origin-${side}`, 'witnessFaults', { stored: first, received: elsewhere, proof: [], policy: both });
  add(`faults-origin-not-listed-${side}`, 'witnessFaults', { stored: elsewhere, received: elsewhere, proof: [], policy: newKeys });
  add(`log-restore-origin-${side}`, 'checkLogState', { state: { checkpoint: 'first' }, notes: [first, elsewhere], policy: both });
  add(`restore-origin-${side}`, 'checkWitnessState', { notes: [first, elsewhere] });
  add(`publish-origin-${side}`, 'publishCheckpoint', { stored: { checkpoint: side, lines: [other] }, next: { checkpoint: 'first', lines: ['log-first'] }, policy: both });
  add(`monitor-origin-${side}`, 'getMonitorCheckpoint', { ...ed, lines: ['ed25519-none', 'a87'], witness: 'a87', origin });
  add(`subtree-signatures-origin-${side}`, 'verifySubtreeSignatures', { checkpoint: 'one', origin, policy: ['log <log-ed>', 'quorum none'] });
  add(`views-origin-${side}`, 'compareWitnessViews', { ...first, policy: both, prefix: 'a', view: elsewhere });
}

// Evidence. The checkpoint `wrong-empty` has size 0 and the root of the checkpoint `first`.
const signedBy = checkpoint => ({ checkpoint, lines: [`log-${checkpoint}`, `witness-${checkpoint}`] });
const hash = 'ab'.repeat(32);
add('follow-two-roots', 'verifyInconsistency', { stored: signedBy('first'), received: signedBy('other-first'), proof: [], policy: newKeys });
add('follow-two-roots-and-a-hash', 'verifyInconsistency', { stored: signedBy('first'), received: signedBy('other-first'), proof: [hash], policy: newKeys });
add('faults-two-sizes', 'witnessFaults', { stored: signedBy('first'), received: signedBy('second'), proof: [], policy: newKeys });
add('faults-two-sizes-and-a-hash', 'witnessFaults', { stored: signedBy('first'), received: signedBy('second'), proof: [hash], policy: newKeys });
add('faults-same-root-larger-size', 'witnessFaults', { stored: signedBy('wrong-empty'), received: signedBy('first'), proof: [], policy: newKeys });
add('faults-same-root-smaller-size', 'witnessFaults', { stored: signedBy('first'), received: signedBy('wrong-empty'), proof: [], policy: newKeys });
add('views-same-root-larger-size', 'compareManyWitnessViews', { ...signedBy('wrong-empty'), policy: ['log <log>', 'witness a <witness>', 'witness b <b87>', 'quorum a'],
  views: { a: signedBy('first'), b: { checkpoint: 'other-second', lines: ['log-other-second'] } } });
add('views-same-root-smaller-size', 'compareManyWitnessViews', { ...signedBy('first'), policy: newKeys, views: { a: signedBy('wrong-empty') } });
add('views-two-roots-of-size-1', 'compareManyWitnessViews', { ...signedBy('first'), policy: newKeys, views: { a: signedBy('other-first') } });

// The state of a log.
const append = (checkpoint, input) => ({ logKey: 'log', state: { checkpoint }, ...input });
add('commit-repeat-same-root-larger-size', 'commitAppend', append('first', { entries: ['b'], previous: { checkpoint: 'first', size: '2' } }));
add('commit-repeat-same-root-smaller-size', 'commitAppend', append('second', { entries: ['c'], previous: { checkpoint: 'second', size: '1' } }));
add('commit-repeat-from-size-1', 'commitAppend', append('second', { entries: ['c', 'd'], previous: { checkpoint: 'first' } }));
for (const [id, checkpoint, size] of [['minus-1', 'empty', '-1'], ['max', 'first', max], ['2-64', 'first', over]]) add(`commit-state-size-${id}`, 'commitAppend', { logKey: 'log', state: { checkpoint, size }, entries: ['b'] });
for (const time of [0, 1]) add(`commit-clock-${time}`, 'commitAppend', append('first', { entries: ['b'], at: time }));
add('log-restore-same-root-smaller-size', 'checkLogState', { state: { checkpoint: 'second', size: '1', files: { 'tile/0/000.p/2': 64 } }, notes: [{ checkpoint: 'second', lines: ['log-second'] }], policy: newKeys });
add('append-to-size-1', 'appendEntries', {});
for (const [id, changed] of [['tile', 'tile/0/000.p/1'], ['bundle', 'tile/entries/000.p/1']]) add(`append-to-size-1-changed-${id}`, 'appendEntries', { changed });
for (const [id, octets] of [['empty', 0], ['longest', 65535]]) add(`bundle-of-the-${id}-entry`, 'entriesFromTiles', { octets });
add('tile-level-minus-1', 'formatTilePath', { level: -1, index: '0' });
add('tile-level-0', 'formatTilePath', { level: 0, index: '0' });
add('partial-tile-gone-with-cut-body', 'readTile', { path: 'tile/0/000.p/1', replies: [{ status: 404, octets: 10, cut: true }, { octets: 8192 }] });

// Clocks at zero, and the publication of a checkpoint.
add('subtree-clock-0', 'collectSubtreeSignatures', { ...note, end: 1, policy: ['log <log-ed>', 'quorum none'], at: 0 });
add('publish-clock-0', 'publishCheckpoint', { next: note, policy: ['log <log-ed>', 'quorum none'], at: 0 });
for (const attempts of [16, 17]) add(`publish-attempts-${attempts}`, 'publishCheckpoint', { next: note, policy: ['log <log-ed>', 'quorum none'], attempts });
add('publish-larger-size-with-later-quorum', 'publishCheckpoint', { stored: { checkpoint: 'one', lines: ['ed25519-none', 'a87'] }, next: { checkpoint: 'two', lines: ['log-two', 'witness-two-later'] },
  policy: ['log <log-ed>', 'log <log>', 'witness a <a87>', 'witness n <witness>', 'group g any a n', 'quorum g'] });
// Two lines of unlisted keys fill the checkpoint to its limit, or to one byte more.
const old = { filler: 'f.example/1', octets: 390000 }, lengthOf = item => Buffer.byteLength(lineOf(vector, item));
const left = 1048576 - Buffer.byteLength(noteOf(vector, note)) - lengthOf(old);
let filler = 'f.example/2';
while ((left - 6 - filler.length) % 4 !== 0) filler += 'x';
const octets = (left - 6 - filler.length) / 4 * 3;
for (const [id, name] of [['at-the-limit', filler], ['over-the-limit', filler + 'x']]) add(`publish-lines-${id}`, 'publishCheckpoint', { stored: { ...note, lines: ['ed25519-none', old] },
  next: { ...note, lines: ['ed25519-none', { filler: name, octets }] }, policy: ['log <log-ed>', 'quorum none'], countBytes: true });

// Each group has one key of the name that both groups have, and one key of a smaller name.
add('quorum-names-in-two-groups', 'quorumIntersection', { policy: ['witness b1 <log-44-as-witness>', 'witness a1 <a87>', 'witness b2 <log-87-as-witness>', 'witness a2 <b87>',
  'group g all b1 a1', 'group h all b2 a2', 'group q all g h', 'quorum q'] });

for (const [suffix, input] of Object.entries(inputs)) {
  const id = 'names-and-comparisons-' + suffix;
  const { expected, ...details } = await runCase(vector, { ...input, id }, record);
  vector.cases.push({ id, expected, ...(Object.keys(details).length && { details }), input });
}
const text = JSON.stringify(vector, null, 1) + '\n';
writeFileSync(new URL('../vectors/names-and-comparisons.json', import.meta.url), text);
console.log('names-and-comparisons vectors', vector.cases.length, 'signatures', vector.signatures.length, text.length);
