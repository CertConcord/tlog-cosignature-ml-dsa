// Freeze checkpoints in which not all witness lines have space. The Ed25519 log lines are
// those of two earlier vectors, and ML-DSA-44 lines are stored in tlog-policy.json. New
// signatures are ML-DSA-87 only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runCase } from '../reference/line-limit-quorum-fixtures.mjs';
import { expectedOf } from '../reference/tlog-publish-fixtures.mjs';
import { buildNote, checkpoints, sha } from '../reference/witness-collect-fixtures.mjs';

const at = 1700000100, skew = 30, maxBytes = 1048576;
const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const paths = ['vectors/key-rotation.json', 'vectors/tlog-policy.json', 'vectors/monitor-65-signatures.json', 'vectors/combined-capacity.json'];
const [, , many, full] = paths.map(path => JSON.parse(read(path)));
const { origin, size, rootHex } = many;
const vector = {
  schemaVersion: 1,
  scope: 'Checkpoints in which not all witness lines have space, and the quorum of the lines that are kept',
  source: { policy: 'c2spPolicy', signedNote: 'c2spNote', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors: Object.fromEntries(paths.map(path => [path, sha(read(path))])),
  at, maxFutureSkew: skew,
  checkpoints: { many: { origin, size, rootHex }, full: { origin, size, rootHex, extension: full.extensionBytes } },
  keys: {}, lines: {}, cases: [],
};
const trees = { ...checkpoints, many: vector.checkpoints.many };
const lineOf = (name, parts) => `\u2014 ${name} ${Buffer.concat(parts).toString('base64')}\n`;

const manyLines = Buffer.from(many.request64Utf8Hex, 'hex').toString().split('\n\n')[2].match(/.*\n/g);
assert.equal(manyLines.length, 64);
for (const [i, spkiHex] of many.logSpkiHex.slice(0, 62).entries()) {
  vector.keys[`log-${i}`] = { role: 'log', name: origin, algorithm: 'ed25519', spkiHex };
  vector.lines[`many-log-${i}`] = { key: `log-${i}`, checkpoint: 'many', text: manyLines[i] };
}
for (let i = 0; i < 10; i++) {
  const keyID = Buffer.from(manyLines[i].split(' ')[2], 'base64').subarray(0, 4);
  vector.lines[`full-log-${i}`] = { key: `log-${i}`, checkpoint: 'full', text: lineOf(origin, [keyID, Buffer.from(full.logSignatureHex[i], 'hex')]) };
}

const pairs = {};
const names = { ...Object.fromEntries(['w0', 'w1', 'w2', 'w3', 'w4'].map(id => [id, `witness.example/${id}`])),
  l0: `witness.example/l0-${'x'.repeat(236)}`, l1: `witness.example/l1-${'x'.repeat(236)}` };
for (const [id, name] of Object.entries(names)) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role: 'witness', name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
function line(id, key, checkpoint, timestamp = at) {
  const { name } = vector.keys[key], tree = trees[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const signature = sign(null, subtreeInput({ name, origin: tree.origin, start: 0n, end: BigInt(tree.size), root: Buffer.from(tree.rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  vector.lines[id] = { key, checkpoint, timestamp, text: lineOf(name, [mlDsa87KeyID(name, pairs[key].publicKey), stamp, signature]) };
}
const near = at + skew + 10, far = at + skew + 20;
for (const id of ['w0', 'w1', 'w2', 'w3', 'w4']) for (const checkpoint of ['next', 'many']) line(`${id}-${checkpoint}`, id, checkpoint);
for (const id of ['w1', 'w2', 'w3']) line(`${id}-many-near`, id, 'many', near);
for (const id of ['w1', 'w2', 'w3']) line(`${id}-many-far`, id, 'many', far);
line('w1-next-near', 'w1', 'next', near);
for (const id of ['l0', 'l1', 'w0']) line(`${id}-one`, id, 'one');

const group = (name, rule, ...members) => `group ${name} ${rule} ${members.join(' ')}`;
const all = (...ids) => [group('q', 'all', ...ids), 'quorum q'], any = (...ids) => [group('q', 'any', ...ids), 'quorum q'];

// collectWitnessLines. `free` is the number of free lines, and `freeBytes` that of free bytes.
const urls = ids => ids.map(id => `witness ${id} <${id}> <url:${id}>`);
const answers = (ids, checkpoint) => Object.fromEntries(ids.map(id => [id, [{ status: 200, lines: [vector.lines[`${id}-${checkpoint}`] ? `${id}-${checkpoint}` : id] }]]));
const met = 'QUORUM_MET', unmet = 'QUORUM_NOT_MET', yes = 'ADDED', no = 'WITNESS_NO_SPACE', kept = 'KEPT', failed = 'ADD_CHECKPOINT_HTTP_STATUS';
async function collect(id, ids, rules, { free, freeBytes, checkpoint = 'next', logs = ['log-next'], lines = [], replies = {}, ...extra }, expected, results) {
  const item = { id: 'line-limit-quorum-' + id, function: 'collectWitnessLines', checkpoint, lines: [...logs, ...lines],
    policy: [...logs.map(log => `log <${log === 'log-next' ? 'rotation-log' : log}>`), ...urls(ids), ...rules],
    replies: { ...answers(ids, checkpoint), ...replies }, ...(lines.length && { keepLines: true }), ...extra };
  if (free !== undefined) item.fill = { count: 64 - free - item.lines.length };
  if (freeBytes !== undefined) {
    item.fill = { count: 1, bytes: 5, pad: 0 };
    const length = () => Buffer.byteLength(buildNote({ ...vector, checkpoints: undefined }, item)), target = maxBytes - freeBytes;
    // Three payload bytes are four characters, and the name takes the rest.
    item.fill.bytes += 3 * Math.floor((target - length()) / 4);
    item.fill.pad = target - length();
    assert.equal(length(), target, id);
  }
  const outcome = await runCase(vector, item);
  assert.equal(outcome.expected, expected, `${id} ${JSON.stringify(outcome)}`);
  assert.deepEqual(outcome.witnesses.map(({ result }) => result), results, id);
  vector.cases.push({ ...item, ...outcome });
}
const three = ['w0', 'w1', 'w2'], four = [...three, 'w3'];
const tree = [group('a', 'all', 'w0', 'w1', 'w2'), group('q', 'any', 'a', 'w3'), 'quorum q'];

await collect('two-needed-lines-for-two-places', three, all('w1', 'w2'), { free: 2 }, met, [no, yes, yes]);
await collect('three-lines-for-three-places', three, all('w1', 'w2'), { free: 3 }, met, [yes, yes, yes]);
await collect('one-witness-instead-of-a-group', four, tree, { free: 2 }, met, [yes, no, no, yes]);
await collect('the-quorum-is-one-witness', three, ['quorum w2'], { free: 1 }, met, [no, no, yes]);
await collect('free-places-are-used-in-policy-order', four, ['quorum w3'], { free: 3 }, met, [yes, yes, no, yes]);
await collect('groups-in-a-group', [...four, 'w4'], [group('a', 'any', 'w1', 'w2'), group('b', 'all', 'w3', 'w4'), group('q', 'all', 'a', 'b'), 'quorum q'], { free: 3 }, met, [no, yes, no, yes, yes]);
await collect('two-of-three', four, [group('q', 2, 'w1', 'w2', 'w3'), 'quorum q'], { free: 2 }, met, [no, yes, yes, no]);
await collect('the-group-order-decides', three, any('w2', 'w1'), { free: 1 }, met, [no, no, yes]);
await collect('a-quorum-that-is-met-changes-nothing', three, any('w2', 'w0'), { free: 2 }, met, [yes, yes, no]);
await collect('no-quorum-is-needed', three, ['quorum none'], { free: 2 }, met, [yes, yes, no]);
await collect('all-lines-do-not-meet-the-quorum', four, all('w2', 'w3'), { free: 2, replies: { w3: [{ status: 503 }] } }, unmet, [yes, yes, no, failed]);
await collect('the-smallest-set-does-not-fit', three, all(...three), { free: 2 }, unmet, [yes, yes, no]);
await collect('no-free-place', three, any('w1'), { free: 0 }, unmet, [no, no, no]);

await collect('a-line-in-the-checkpoint-costs-nothing', three, all('w1', 'w2'), { free: 1, lines: ['w1-next'] }, met, [no, kept, yes]);
await collect('a-line-in-the-checkpoint-and-a-new-one-against-two', [...four, 'w4'], [group('a', 'all', 'w1', 'w2'), group('b', 'all', 'w3', 'w4'), group('q', 'any', 'b', 'a'), 'quorum q'],
  { free: 1, lines: ['w1-next'] }, met, [no, kept, yes, no, no]);
await collect('a-line-in-the-checkpoint-and-a-new-one-meet-the-quorum', four, [group('a', 'all', 'w0', 'w1'), group('q', 'any', 'w3', 'a'), 'quorum q'], { free: 2, lines: ['w1-next'] }, met, [yes, kept, yes, no]);
await collect('a-replaced-line-costs-nothing', three, all('w1', 'w2'), { free: 1, lines: ['w1-next-near'] }, met, [no, yes, yes]);
await collect('the-time-of-a-line-is-reached', three, all('w1', 'w2'), { free: 1, lines: ['w1-next-near'], replies: { w1: [{ status: 503 }] }, later: at + 10 }, met, [no, failed, yes]);
await collect('the-time-of-a-line-is-not-reached', three, all('w1', 'w2'), { free: 1, lines: ['w1-next-near'], replies: { w1: [{ status: 503 }] }, later: at + 9 }, unmet, [yes, failed, no]);

// The clock is read at the start, for two responses and at the end. A smaller value than an earlier one is not used.
const readings = (...added) => ({ free: 1, lines: ['w1-next-near'], replies: { w1: [{ status: 503 }] }, clock: added.map(seconds => at + seconds) });
await collect('the-time-is-reached-at-the-last-reading', three, all('w1', 'w2'), readings(0, 0, 0, 10), met, [no, failed, yes]);
await collect('the-time-is-not-reached-at-the-last-reading', three, all('w1', 'w2'), readings(0, 0, 0, 9), unmet, [yes, failed, no]);
await collect('the-time-is-reached-at-an-earlier-reading', three, all('w1', 'w2'), readings(0, 10, 0, 0), met, [no, failed, yes]);

await collect('bytes-for-one-line', three, any('w2'), { freeBytes: 7000 }, met, [no, no, yes]);
const old = { checkpoint: 'one', logs: ['log-old', 'log-new'] }, mixed = ['a87', 'l0', 'l1', 'd44', 'e44'];
const sets = [group('few', 'all', 'l0', 'l1'), group('light', 'all', 'd44', 'e44', 'a87'), group('q', 'any', 'few', 'light'), 'quorum q'];
const bytesOf = ids => ids.reduce((sum, id) => sum + Buffer.byteLength(vector.lines[`${id}-one`]?.text ?? JSON.parse(read(paths[1])).lines[id]), 0);
const few = bytesOf(['l0', 'l1']), light = bytesOf(['d44', 'e44', 'a87']);
assert(few > light);
await collect('the-fewest-lines', mixed, sets, { ...old, freeBytes: few }, met, [no, yes, yes, no, no]);
await collect('the-fewest-bytes', mixed, sets, { ...old, freeBytes: few - 1 }, met, [yes, no, no, yes, yes]);
await collect('the-fewest-bytes-fit-exactly', mixed, sets, { ...old, freeBytes: light }, met, [yes, no, no, yes, yes]);
await collect('one-byte-less-than-the-fewest', mixed, sets, { ...old, freeBytes: light - 1 }, unmet, [yes, yes, no, no, no]);
await collect('fewer-bytes-of-two-single-lines', ['w0', 'l0', 'd44'], any('l0', 'd44'), { ...old, freeBytes: few / 2 }, met, [no, no, yes]);

// publishCheckpoint. A note has the first log lines of its checkpoint. With 62 of them there
// are two free lines, and the text `full` has space for one witness line after ten.
const plain = ids => ids.map(id => `witness ${id} <${id}>`);
const note = (checkpoint, logs, ...lines) => ({ checkpoint, logs, lines: lines.map(name => name.includes('-') ? name.replace('-', '-many-') : `${name}-many`) });
async function publish(id, rules, stored, calls, expected, lines, extra = {}) {
  const item = { id: 'line-limit-quorum-' + id, function: 'publishCheckpoint', policy: [...plain(four), ...rules], stored, calls, steps: ['a finish'], ...extra };
  const outcome = await runCase(vector, item);
  assert.equal(expectedOf(outcome), expected, `${id} ${JSON.stringify(outcome)}`);
  assert.deepEqual(outcome.final.lines, lines.map(name => name.includes('-') ? name.replace('-', '-many-') : `${name}-many`), id);
  vector.cases.push({ ...item, expected, ...outcome });
}
const m = (...lines) => note('many', 62, ...lines), either = [group('a', 'all', 'w1', 'w2'), group('b', 'all', 'w0', 'w3'), group('q', 'any', 'a', 'b'), 'quorum q'];
await publish('the-given-note-has-the-quorum', all('w1', 'w2'), m('w0'), { a: m('w1', 'w2') }, 'PUBLISHED_MET', ['w1', 'w2']);
await publish('the-joined-note-has-space', all('w1', 'w2'), note('many', 61, 'w0'), { a: note('many', 61, 'w1', 'w2') }, 'PUBLISHED_MET', ['w0', 'w1', 'w2']);
await publish('the-stored-note-has-the-quorum', all('w1', 'w2'), m('w1', 'w2'), { a: m('w0') }, 'KEPT_MET', ['w1', 'w2']);
await publish('only-the-joined-note-has-the-quorum', all('w1', 'w2'), m('w1'), { a: m('w2') }, 'PUBLISHED_MET', ['w1', 'w2']);
await publish('the-joined-note-is-first-of-three-now', any('w0', 'w3'), m('w3'), { a: m('w0') }, 'PUBLISHED_MET', ['w0', 'w3']);
await publish('the-stored-note-is-first-of-two-now', either, m('w1', 'w2'), { a: m('w0', 'w3') }, 'KEPT_MET', ['w1', 'w2']);
await publish('the-given-note-is-earlier', either, m('w1', 'w2-far'), { a: m('w0', 'w3-near') }, 'PUBLISHED_UNMET', ['w0', 'w3-near']);
await publish('the-stored-note-is-earlier', either, m('w1', 'w2-near'), { a: m('w0', 'w3-far') }, 'KEPT_UNMET', ['w1', 'w2-near']);
await publish('the-stored-note-is-first-of-two-later', either, m('w1', 'w2-near'), { a: m('w0', 'w3-near') }, 'KEPT_UNMET', ['w1', 'w2-near']);
await publish('the-given-note-has-it-now-and-the-stored-later', either, m('w1', 'w2-near'), { a: m('w0', 'w3') }, 'PUBLISHED_MET', ['w0', 'w3']);
await publish('the-joined-note-is-first-of-two-later', any('w1'), m('w1-near'), { a: m('w0') }, 'PUBLISHED_UNMET', ['w0', 'w1-near']);
await publish('the-joined-note-is-first-of-all-later', any('w1'), note('many', 61, 'w0', 'w1-near'), { a: note('many', 61, 'w1-near', 'w2') }, 'PUBLISHED_UNMET', ['w0', 'w1-near', 'w2']);
await publish('no-note-has-the-quorum', all('w2', 'w3'), m('w0'), { a: m('w1', 'w2') }, 'PUBLISHED_UNMET', ['w0', 'w1']);
await publish('lines-of-both-notes-would-have-the-quorum', all('w1', 'w2'), m('w0', 'w1'), { a: m('w0', 'w2') }, 'PUBLISHED_UNMET', ['w0', 'w1']);
const f = (...lines) => note('full', 10, ...lines);
await publish('bytes-and-the-given-note', any('w1'), f('w0'), { a: f('w1') }, 'PUBLISHED_MET', ['w1']);
await publish('bytes-and-the-stored-note', any('w1'), f('w1'), { a: f('w0') }, 'KEPT_MET', ['w1']);
await publish('the-given-note-after-a-lost-write', all('w1', 'w2'), null, { a: m('w1', 'w2'), b: m('w0') }, 'PUBLISHED_MET_AND_PUBLISHED_UNMET', ['w1', 'w2'], { steps: ['a read', 'b finish', 'a finish'] });
await publish('the-stored-note-after-a-lost-write', either, m('w0'), { a: m('w1', 'w2'), b: m('w0', 'w3') }, 'KEPT_MET_AND_PUBLISHED_MET', ['w0', 'w3'], { steps: ['a read', 'b finish', 'a finish'] });
await publish('two-of-four', [group('q', 2, ...four), 'quorum q'], m('w3-near'), { a: m('w1') }, 'PUBLISHED_UNMET', ['w1', 'w3-near']);

const output = new URL('../vectors/line-limit-quorum.json', import.meta.url);
writeFileSync(output, JSON.stringify(vector, null, 1) + '\n', { flag: 'wx' });
console.log(vector.cases.length, 'cases');
