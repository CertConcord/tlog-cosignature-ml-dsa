// Freeze calls whose input is at a limit of a number or a length, or one step beyond it.
// The signatures are new ML-DSA-87 signatures, and their private keys are not kept. The
// ML-DSA-44 key signs nothing. The Ed25519 signatures come from the merged vectors.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { MLDSA87_PRIVATE_SIGNATURE_TYPE, mlDsa44C2spKeyID, mlDsa87C2spKeyID, mlDsa87RawPublicKey } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runCase, textOf } from '../reference/number-limits-fixtures.mjs';

const W = 'witness.example/w', L = 'log.example/l', at = 1700000000, top = 2n ** 64n - 1n;
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map(part => Buffer.from(part)))).digest();
const root = sha256('root'), leaves = [sha256([0], [0]), sha256([0], [1])], grown = sha256([1], ...leaves), b32 = root.toString('base64');
const vector = {
  schemaVersion: 1,
  scope: 'Inputs at the limits of numbers and lengths and one step beyond them',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sources: ['vectors/combined-capacity.json', 'vectors/monitor-65-signatures.json'].map(path => ({ path, sha256: sha256(readFileSync(new URL('../' + path, import.meta.url))).toString('hex') })),
  at, rootHex: root.toString('hex'), keys: {}, verifierKeys: {}, lines: {}, signatures: [], cases: [], pairs: [], oneSided: [],
};
const pairs = {}, ids = {};
for (const [id, name, algorithm, keyID] of [['witness', W, 'ml-dsa-87', mlDsa87KeyID], ['oldWitness', W, 'ml-dsa-87', mlDsa87KeyID], ['log', L, 'ml-dsa-87', mlDsa87C2spKeyID], ['mlDsa44Witness', W, 'ml-dsa-44', mlDsa44C2spKeyID]]) {
  pairs[id] = generateKeyPairSync(algorithm);
  ids[id] = keyID(name, pairs[id].publicKey).toString('hex');
  vector.keys[id] = { name, algorithm, spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
const signed = (key, input) => sign(null, input, { key: pairs[key].privateKey, context: Buffer.alloc(0) });
const u64 = value => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(value)); return bytes; };
// Keeps each signature that a case asks for.
function record(key, input) {
  const inputSha256 = sha256(input).toString('hex'), found = vector.signatures.find(item => item.key === key && item.inputSha256 === inputSha256);
  if (found) return Buffer.from(found.base64, 'base64');
  const bytes = signed(key, input);
  vector.signatures.push({ key, inputSha256, base64: bytes.toString('base64') });
  return bytes;
}
function store(label, key, { time = at, size = 1n, tree = root } = {}) {
  const { name } = vector.keys[key], signature = signed(key, subtreeInput({ name, origin: L, start: 0n, end: size, root: tree, timestamp: BigInt(time) }));
  vector.lines[label] = { key, size: size.toString(), rootHex: tree.toString('hex'), timestamp: String(time), text: `\u2014 ${name} ${Buffer.concat([Buffer.from(ids[key], 'hex'), u64(time), signature]).toString('base64')}\n` };
}
store('witness', 'witness'); store('witness-time-1', 'witness', { time: 1 });
store('log', 'log'); store('log-time-1', 'log', { time: 1 }); store('log-size-2', 'log', { size: 2n, tree: grown });
const material = Buffer.concat([Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE, 'hex'), mlDsa87RawPublicKey(pairs.witness.publicKey)]);
vector.verifierKeys = {
  log: `${L}+${ids.log}+${Buffer.concat([Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE, 'hex'), mlDsa87RawPublicKey(pairs.log.publicKey)]).toString('base64')}`,
  witness: `${W}+${ids.witness}+${material.toString('base64')}`,
  nameOfOneCharacter: `a+${mlDsa87KeyID('a', pairs.witness.publicKey).toString('hex')}+${material.toString('base64')}`,
  oneByteMore: `${W}+${ids.witness}+${Buffer.concat([material, Buffer.from([1])]).toString('base64')}`,
};

const repeat = (text, times) => ({ repeat: text, times }), line = id => ({ line: id }), key = id => ({ key: id });
// A signature line without a real signature: the key ID, then `times` bytes of one value.
const other = (times, fill = '09', id = '01020304') => ['\u2014 ' + W + ' ', { base64: id, fill, times }, '\n'];
const body = (extra = '') => `${L}\n1\n${b32}\n${extra}`;
const note = (...parts) => [body() + '\n', ...parts.flat()], plain = note(other(8));
const lengthOf = parts => Buffer.byteLength(textOf(vector, parts));
// A note of a fixed size: one extension line fills it.
const filled = (size, head) => { const parts = fill => [head, body(), repeat('x', fill), '\n\n', ...other(8)]; return parts(size - lengthOf(parts(0))); };
const threeLines = [...other(8), ...other(8, '09', '05060708'), ...other(8, '09', '090a0b0c')];

const values = {};
const add = (id, call, input) => { assert(!Object.hasOwn(values, id), id); values[id] = { call, ...input }; };
for (const code of [0x1fff, 0x2000, 0x200a, 0x200b, 0x21, 0x2b, 0xd7ff, 0xd800, 0xdfff, 0xe000]) add(`name-u${code.toString(16)}`, 'c2spNameBytes', { before: 1, codePoint: code, after: 1 });
for (const code of [0x7f, 0x80, 0x7ff, 0x800, 0xffff, 0x10000]) for (const size of [255, 256])
  add(`name-u${code.toString(16)}-${size}-bytes`, 'c2spNameBytes', { before: size - Buffer.byteLength(String.fromCodePoint(code)), codePoint: code, after: 0 });

const requestHead = `subtree 0 1\n${b32}\n\n`;
for (const size of [1048576, 1048577]) {
  const head = `${requestHead}${body()}\n`, rest = size - Buffer.byteLength(head) - Buffer.byteLength('\u2014 a \n');
  add(`sign-bytes-${size}`, 'processSignSubtreeBytes', { text: [`${head}\u2014 a${'b'.repeat(rest % 4)} `, repeat('A', rest - rest % 4), '\n'] });
  add(`request-${size}`, 'parseSubtreeRequest', { text: filled(size, requestHead) });
  add(`add-request-${size}`, 'parseAddCheckpointRequest', { text: filled(size, 'old 0\n\n') });
  add(`add-bytes-previous-key-${size}`, 'processAddCheckpointBytes', { text: [repeat('a', size)], previousKey: 'empty object' });
}
for (const size of [8192, 8193]) {
  add(`post-sign-${size}`, 'postSignSubtree', { text: [requestHead, ...note(line('witness'))], reply: [repeat('A', size - 1), '\n'] });
  add(`response-${size}`, 'parseSubtreeResponse', { text: [repeat('A', size - 1), '\n'] });
}
for (const count of [63, 64]) add(`checkpoint-empty-line-and-${count}`, 'parseCheckpointEnvelope', { text: [body() + '\n\n', ...Array.from({ length: count }, (_, index) => other(8, '09', u64(index).toString('hex').slice(8))).flat()] });
// A tree of size 0 has one valid root, so both cases use it. With another root the size is not reached.
const emptyRoot = sha256('').toString('hex');
for (const [size, node] of [[0, emptyRoot], [1, emptyRoot]]) add(`direct-subtree-proof-size-${size}`, 'validSubtreeProof', { start: 0, end: 1, size, node: { bytes: 32, fill: node }, tree: { bytes: 32, fill: node } });
add('checkpoint-plain', 'parseCheckpointEnvelope', { text: plain });
add('checkpoint-two-lines', 'parseCheckpointEnvelope', { text: [`${L}\n1\n\n`, ...other(8)] });
add('checkpoint-extension-1', 'parseCheckpointEnvelope', { text: [body('x\n') + '\n', ...other(8)] });
for (const size of [31, 33]) add(`checkpoint-root-${size}`, 'parseCheckpointEnvelope', { text: [`${L}\n1\n`, { base64: '', fill: '09', times: size }, '\n\n', ...other(8)] });
for (const size of [4, 5]) add(`checkpoint-payload-${size}`, 'parseCheckpointEnvelope', { text: note(other(size - 4)) });
add('encode-separator-0', 'encodeSubtreeRequest', { text: ['\n\n', ...threeLines] });
add('encode-separator-1', 'encodeSubtreeRequest', { text: ['a\n\n', ...threeLines] });
add('encode-no-signature-line', 'encodeSubtreeRequest', { text: [body() + '\n'] });
add('encode-plain', 'encodeSubtreeRequest', { text: plain });
for (const [size, start] of [[0, '\n\n'], [1, 'a\n\n']]) {
  add(`request-separator-${size}`, 'parseSubtreeRequest', { text: [start, ...plain] });
  add(`request-first-line-${size}`, 'parseSubtreeRequest', { text: [start.slice(0, -1), repeat('A', 3000), '\n\n', ...plain] });
  add(`add-separator-${size}`, 'parseAddCheckpointRequest', { text: [start, ...plain] });
}
for (const size of [2929, 2930]) add(`request-first-part-${size}`, 'parseSubtreeRequest', { text: ['subtree 0 1\n', repeat('A', size - 12), '\n\n', ...plain] });
for (const count of [63, 64]) add(`request-${count}-lines`, 'parseSubtreeRequest', { text: [`subtree 0 1\n${b32}\n`, repeat('A\n', count), '\n', ...plain] });
for (const [who, id, size] of [['44', 'mlDsa44Witness', 2420], ['87', 'witness', 4627]])
  for (const [label, times] of [['7-bytes', 7], ['time-0', 8 + size], ['time-0-one-more', 9 + size]]) add(`verify-${who}-${label}`, 'verifySubtreeCheckpoint', { key: id, text: note(other(times, '00', ids[id])) });
for (const [label, start, end, timestamp] of [['start-minus-1', -1, 0, 0], ['start-0', 0, top, 0], ['end-2-64', top + 1n, top + 1n, 0], ['time-start-1', 1, 2, 1], ['time-top', 0, 1, top], ['time-minus-1', 0, 1, -1], ['time-2-64', 0, 1, top + 1n]])
  add(`input-${label}`, 'subtreeInput', { start: String(start), end: String(end), timestamp: String(timestamp) });
for (const [label, signatureBytes] of [['', 4627], ['-one-less', 4626], ['-one-more', 4628]]) add('verify-cosignature' + label, 'verifyCosignature', { timestamp: '5', signatureBytes });

const growth = state => ({ text: [`old 1\n${leaves[1].toString('base64')}\n\n${L}\n2\n${grown.toString('base64')}\n\n`, line('log-size-2')], state: { size: '1', rootHex: leaves[0].toString('hex'), timestamp: '5', ...state } });
add('add-state-root-32', 'processAddCheckpoint', growth());
add('add-state-root-33', 'processAddCheckpoint', growth({ rootHex: leaves[0].toString('hex') + '01' }));
add('add-state-size-top', 'processAddCheckpoint', growth({ size: String(top) }));
add('add-state-size-2-64', 'processAddCheckpoint', growth({ size: String(top + 1n) }));
for (const [label, size] of [['top', top], ['2-64', top + 1n], ['21-digits', '1'.repeat(21)]]) add(`add-old-${label}`, 'parseAddCheckpointRequest', { text: [`old ${size}\n\n`, ...plain] });
for (const size of [2860, 2861]) add(`add-first-part-${size}`, 'parseAddCheckpointRequest', { text: ['old 0\n', repeat('A', size - 6), '\n\n', ...plain] });
add('add-63-hashes', 'parseAddCheckpointRequest', { text: ['old 0\n', repeat(b32 + '\n', 63), '\n', ...plain] });
for (const count of [63, 64]) add(`add-other-first-line-${count}`, 'parseAddCheckpointRequest', { text: ['x\n', repeat('A\n', count), '\n', ...plain] });
for (const fill of [60, 61, 62]) add(`add-previous-key-note-${1055018 - 61 + fill}`, 'processAddCheckpointWithPreviousKey', { logLines: 14, firstNameFill: fill, witnessNameBytes: 100 });
for (const time of [0, 1]) {
  add(`add-bytes-at-${time}-too-long`, 'processAddCheckpointBytes', { at: time, text: [repeat('a', 1048577)] });
  add(`add-at-${time}`, 'processAddCheckpoint', { at: time, text: ['old 0\n\n', ...note(line('log-time-1'))] });
}
for (const size of [1055018, 1055019]) add(`direct-monitor-note-${size}`, 'processMonitorCheckpoint', { text: [repeat('x', size - 1), '\n'] });
add('log-line-7-bytes', 'logSignatureStatus', { text: note(['\u2014 ' + L + ' ', { base64: ids.log, fill: '00', times: 7 }, '\n']) });
add('log-line-exact', 'logSignatureStatus', { text: note(line('log')) });

const added = { text: ['old 0\n\n', ...note(line('log'))] }, monitored = (log, own) => ({ reply: note(line(log), own) });
for (const size of [65536, 65537]) add(`post-add-${size}`, 'postAddCheckpoint', { ...added, reply: [repeat('x', size - 1 - lengthOf([line('witness')])), '\n', line('witness')] });
for (const [label, size] of [['top', top], ['2-64', top + 1n]]) add(`post-add-conflict-${label}`, 'postAddCheckpoint', { ...added, status: 409, contentType: 'text/x.tlog.size', reply: [`${size}\n`] });
const short = (time, more) => ['\u2014 ' + W + ' ', { base64: ids.witness + u64(time).toString('hex'), fill: '00', times: more }, '\n'];
add('post-add-time-only', 'postAddCheckpoint', { ...added, reply: short(at, 0) });
add('post-add-time-and-1', 'postAddCheckpoint', { ...added, reply: short(at, 1) });
add('monitor-time-0-only', 'getMonitorCheckpoint', monitored('log', short(0, 0)));
add('monitor-time-0-and-1', 'getMonitorCheckpoint', monitored('log', short(0, 1)));
for (const [label, times] of [['once', 1], ['twice', 2]]) add(`direct-witness-line-${label}`, 'checkWitnessLine', { text: note(line('witness')), times });
for (const [label, times] of [['at-minus-1', { at: -1 }], ['at-0', { at: 0 }], ['skew-minus-1', { at: 5, maxFutureSkew: -1 }], ['skew-0', { at: 5, maxFutureSkew: 0 }]]) {
  add(`log-line-${label}`, 'logSignatureStatus', { ...times, text: note(line('log-time-1')) });
  add(`post-add-${label}`, 'postAddCheckpoint', { ...times, ...added, reply: [line('witness-time-1')] });
  add(`monitor-${label}`, 'getMonitorCheckpoint', { ...times, ...monitored('log-time-1', line('witness-time-1')) });
  if (label.startsWith('skew')) add(`verify-${label}`, 'verifySubtreeCheckpoint', { ...times, key: 'witness', text: note(line('witness-time-1')) });
}

for (const nodes of [64, 65]) add(`proof-${nodes}-other`, 'formatTlogProof', { nodes, node: 'x', checkpoint: plain });
for (const extraBytes of [0, 1]) add(`proof-extra-${extraBytes}`, 'formatTlogProof', { extraBytes, checkpoint: plain });
for (const [label, role, text] of [['-0-bytes', 'log', [`${W}+${ids.witness}+`]], ['-1-byte', 'log', [`${W}+${ids.witness}+Ag==`]], ['-name-0', 'witness', [`+${ids.witness}+${material.toString('base64')}`]],
  ['-name-1', 'witness', [key('nameOfOneCharacter')]], ['', 'witness', [key('witness')]], ['-one-more', 'witness', [key('oneByteMore')]]]) add('verifier-key' + label, 'parseVerifierKey', { role, text });
for (const [label, text] of Object.entries({ 'ends-with-tab': ['quorum none\t'], none: ['quorum none\n'], 'log-alone': ['log\nquorum none\n'], 'log-1': ['log ', key('log'), '\nquorum none\n'],
  'witness-3': ['witness w ', key('witness'), ' u\nquorum w\n'], 'witness-4': ['witness w ', key('witness'), ' u v\nquorum w\n'], 'quorum-alone': ['quorum\n'] })) add(`policy-${label}`, 'parseTlogPolicy', { text });
const policy = ['log ', key('log'), '\nwitness w ', key('witness'), '\nquorum w\n'];
add('policy-7-bytes', 'verifyCheckpointPolicy', { policy, text: note(line('log'), other(7, '00', ids.witness)) });
add('policy-exact', 'verifyCheckpointPolicy', { policy, text: note(line('log'), line('witness')) });
for (const bytes of [31, 33]) add(`consistency-roots-${bytes}`, 'verifyConsistency', { oldSize: 2, newSize: 2, oldRoot: { bytes, fill: '07' }, newRoot: { bytes, fill: '07' } });
for (const [label, nodes] of [['', []], ['-one-node', [{ bytes: 32, fill: '08' }]]]) add('consistency-1-1' + label, 'verifyConsistency', { oldSize: 1, newSize: 1, oldRoot: { bytes: 32, fill: '07' }, newRoot: { bytes: 32, fill: '07' }, nodes });
for (const [label, size] of [['minus-1', -1], ['0-0', 0]]) add(`direct-consistency-${label}`, 'verifyConsistencyOfEmptyTrees', { size });

// The two cases of a pair are on the two sides of one limit.
const PAIRS = `name-u1fff name-u2000, name-u200b name-u200a, name-u21 name-u2b, name-ud7ff name-ud800, name-udfff name-ue000, ${[0x7f, 0x80, 0x7ff, 0x800, 0xffff, 0x10000].map(code => `name-u${code.toString(16)}-255-bytes name-u${code.toString(16)}-256-bytes`).join(', ')},
  sign-bytes-1048576 sign-bytes-1048577, post-sign-8192 post-sign-8193, response-8192 response-8193, checkpoint-empty-line-and-63 checkpoint-empty-line-and-64, direct-subtree-proof-size-1 direct-subtree-proof-size-0,
  checkpoint-plain checkpoint-two-lines, checkpoint-plain checkpoint-root-31, checkpoint-plain checkpoint-root-33, checkpoint-payload-5 checkpoint-payload-4, encode-separator-1 encode-separator-0, encode-plain encode-no-signature-line,
  request-1048576 request-1048577, request-separator-1 request-separator-0, request-first-line-1 request-first-line-0, request-first-part-2929 request-first-part-2930, request-63-lines request-64-lines,
  verify-44-time-0 verify-44-7-bytes, verify-44-time-0 verify-44-time-0-one-more, verify-87-time-0 verify-87-7-bytes, verify-87-time-0 verify-87-time-0-one-more,
  input-start-0 input-start-minus-1, input-start-0 input-end-2-64, input-start-0 input-time-minus-1, input-time-top input-time-start-1, input-time-top input-time-2-64,
  verify-cosignature verify-cosignature-one-less, verify-cosignature verify-cosignature-one-more, add-state-root-32 add-state-root-33, add-state-size-top add-state-size-2-64, add-old-top add-old-21-digits, add-old-top add-old-2-64,
  add-request-1048576 add-request-1048577, add-separator-1 add-separator-0, add-first-part-2860 add-first-part-2861, add-63-hashes add-other-first-line-64, add-other-first-line-63 add-other-first-line-64,
  log-line-exact log-line-7-bytes, log-line-at-0 log-line-at-minus-1, log-line-skew-0 log-line-skew-minus-1, add-bytes-previous-key-1048576 add-bytes-previous-key-1048577,
  add-previous-key-note-1055018 add-previous-key-note-1055019, add-previous-key-note-1055017 add-previous-key-note-1055018, direct-monitor-note-1055018 direct-monitor-note-1055019, add-bytes-at-1-too-long add-bytes-at-0-too-long, add-at-1 add-at-0,
  post-add-65536 post-add-65537, post-add-conflict-top post-add-conflict-2-64, post-add-time-and-1 post-add-time-only, post-add-at-0 post-add-at-minus-1, post-add-skew-0 post-add-skew-minus-1,
  direct-witness-line-once direct-witness-line-twice, monitor-time-0-and-1 monitor-time-0-only, monitor-at-0 monitor-at-minus-1, monitor-skew-0 monitor-skew-minus-1, verify-skew-0 verify-skew-minus-1,
  proof-64-other proof-65-other, proof-extra-1 proof-extra-0, verifier-key-1-byte verifier-key-0-bytes, verifier-key-name-1 verifier-key-name-0, verifier-key verifier-key-one-more,
  policy-none policy-ends-with-tab, policy-log-1 policy-log-alone, policy-witness-3 policy-witness-4, policy-none policy-quorum-alone, policy-exact policy-7-bytes,
  consistency-1-1 consistency-roots-31, consistency-1-1 consistency-roots-33, consistency-1-1 consistency-1-1-one-node, direct-consistency-0-0 direct-consistency-minus-1`;
const full = id => { assert(Object.hasOwn(values, id), id); return 'number-limits-' + id; };
vector.pairs = PAIRS.split(',').map(pair => pair.trim().split(' ').map(full));
vector.oneSided = [{ id: full('checkpoint-extension-1'), reason: 'an extension without a character is an empty line, which ends the text of the checkpoint before the comparison' }];

for (const [id, input] of Object.entries(values)) {
  const { expected, ...details } = await runCase(vector, input, record);
  vector.cases.push({ id: full(id), input, expected, details });
}
const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/number-limits.json', import.meta.url), text);
console.log('number-limits vectors', vector.cases.length, 'pairs', vector.pairs.length, 'signatures', vector.signatures.length, sha256(text).toString('hex'), text.length);
