// Freeze verifier key, tlog-policy and offline checkpoint cases. The bodies and log
// signatures come from extension-log-line.json. New signatures are witness
// cosignatures; the ML-DSA-44 ones stand for external witnesses, and every key
// exists in memory only.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey, signedNoteKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { describeResult, expandNote, expandPolicy } from '../reference/tlog-policy-fixtures.mjs';
import { parseTlogPolicy, parseVerifierKey, verifyCheckpointPolicy } from '../reference/tlog-policy.mjs';
import { countingForCase, removeCountMarker } from '../reference/quorum-count-fixtures.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const read = path => readFileSync(new URL('../' + path, import.meta.url));
const sourceBytes = read('vectors/extension-log-line.json'), source = JSON.parse(sourceBytes);
const collisionBytes = read('vectors/mldsa-key-id-collision.json'), collision = JSON.parse(collisionBytes);
const { origin, bodies } = source;
const root = Buffer.from(source.rootHex, 'hex');
const size = BigInt(source.size);
const at = 1700000100, witnessTime = 1700000050n;
const keyOf = spkiHex => createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
const rawKey = key => key.export({ format: 'raw-public' });
const vkey = (name, id, type, raw) => `${name}+${id.toString('hex')}+${Buffer.concat([type, raw]).toString('base64')}`;
const typed = (name, type, raw) => vkey(name, signedNoteKeyID(name, type, raw), type, raw);
const T01 = Buffer.from([0x01]), T04 = Buffer.from([0x04]), T06 = Buffer.from([0x06]);
const T87 = Buffer.from('ff' + Buffer.from('certconcord/tlog-ml-dsa-87/v1').toString('hex'), 'hex');
const mlSign = (privateKey, input) => sign(null, input, { key: privateKey, context: Buffer.alloc(0) });

const witnesses = {
  a87: { name: 'witness.example/a87', kind: 'ml-dsa-87' }, b87: { name: 'witness.example/b87', kind: 'ml-dsa-87' },
  c87: { name: 'witness.example/c87', kind: 'ml-dsa-87' },
  d44: { name: 'witness.example/d44', kind: 'ml-dsa-44' }, e44: { name: 'witness.example/e44', kind: 'ml-dsa-44' },
};
for (const item of Object.values(witnesses)) Object.assign(item, generateKeyPairSync(item.kind));
const witnessID = item => item.kind === 'ml-dsa-87' ? mlDsa87KeyID(item.name, item.publicKey) : mlDsa44C2spKeyID(item.name, item.publicKey);
const stamp = value => { const b = Buffer.alloc(8); b.writeBigUInt64BE(value); return b; };
const line = (name, payload) => `\u2014 ${name} ${payload.toString('base64')}\n`;
const flip = bytes => { const copy = Buffer.from(bytes); copy[copy.length - 1] ^= 1; return copy; };
const cosign = (item, timestamp) => mlSign(item.privateKey, subtreeInput({ name: item.name, origin, start: 0n, end: size, root, timestamp }));
const cosigned = (item, timestamp = witnessTime, change = value => value, id = witnessID(item)) =>
  line(item.name, Buffer.concat([id, stamp(timestamp), change(cosign(item, timestamp))]));

const edKey = keyOf(source.keys.ed25519), edRaw = rawKey(edKey);
const log44 = keyOf(source.keys.mldsa44), log87 = keyOf(source.keys.mldsa87);
const otherName = 'other.example/log';
const edSignature = id => Buffer.from(source.lines[id].split(' ')[2], 'base64').subarray(4);
const { a87, b87, c87, d44, e44 } = witnesses;
const colliding = (id, type) => typed(collision.collidingName, type, rawKey(keyOf(collision.keys[id].spkiHex)));

const vkeys = {
  'log-ed': typed(origin, T01, edRaw),
  'log-ed-other-name': typed(otherName, T01, edRaw),
  'log-44': typed(origin, T06, rawKey(log44)),
  'log-87': mlDsa87C2spVerifierKey(origin, log87),
  'log-87-with-hint': mlDsa87WitnessVerifierKey(origin, log87),
  a87: mlDsa87WitnessVerifierKey(a87.name, a87.publicKey),
  b87: mlDsa87WitnessVerifierKey(b87.name, b87.publicKey),
  c87: mlDsa87WitnessVerifierKey(c87.name, c87.publicKey),
  d44: typed(d44.name, T06, rawKey(d44.publicKey)),
  e44: typed(e44.name, T06, rawKey(e44.publicKey)),
  'a87-log-form': mlDsa87C2spVerifierKey(a87.name, a87.publicKey),
  'a87-renamed': mlDsa87WitnessVerifierKey('witness.example/renamed', a87.publicKey),
  'd44-renamed': typed('witness.example/renamed', T06, rawKey(d44.publicKey)),
  'log-44-as-witness': typed('witness.example/shared', T06, rawKey(log44)),
  'log-87-as-witness': mlDsa87WitnessVerifierKey('witness.example/shared', log87),
  'ed-type-01': typed('witness.example/ed', T01, edRaw),
  'ed-type-04': typed('witness.example/ed', T04, edRaw),
  'collide-44-a': colliding('44-44/a', T06), 'collide-44-b': colliding('44-44/b', T06),
  'collide-87-a': colliding('87-87/a', T87), 'collide-87-b': colliding('87-87/b', T87),
  'collide-mixed-44': colliding('44-87/a', T06), 'collide-mixed-87': colliding('44-87/b', T87),
};
const lines = {
  ...Object.fromEntries(['ed25519-none', 'ed25519-one', 'mldsa44-valid', 'mldsa44-bit-flip', 'mldsa44-timestamp-zero',
    'mldsa44-timestamp-future', 'mldsa87-valid', 'mldsa87-bit-flip', 'mldsa87-one-byte-short'].map(id => [id, source.lines[id]])),
  'ed25519-bad': line(origin, Buffer.concat([signedNoteKeyID(origin, T01, edRaw), flip(edSignature('ed25519-none'))])),
  'ed25519-other-name': line(otherName, Buffer.concat([signedNoteKeyID(otherName, T01, edRaw), edSignature('ed25519-none')])),
  a87: cosigned(a87), b87: cosigned(b87), c87: cosigned(c87), d44: cosigned(d44), e44: cosigned(e44),
  'a87-old': cosigned(a87, BigInt(at) - 1000n),
  'a87-skew-limit': cosigned(a87, BigInt(at) + 30n),
  'a87-future': cosigned(a87, BigInt(at) + 31n),
  'd44-old': cosigned(d44, BigInt(at) - 1000n),
  'd44-future': cosigned(d44, BigInt(at) + 31n),
  'a87-zero': cosigned(a87, 0n),
  'd44-zero': cosigned(d44, 0n),
  'a87-bad': cosigned(a87, witnessTime, flip),
  'a87-old-bad': cosigned(a87, BigInt(at) - 1000n, flip),
  'd44-bad': cosigned(d44, witnessTime, flip),
  'a87-short': cosigned(a87, witnessTime, bytes => bytes.subarray(1)),
  'd44-short': cosigned(d44, witnessTime, bytes => bytes.subarray(1)),
  'a87-under-log-id': cosigned(a87, witnessTime, value => value, mlDsa87C2spKeyID(a87.name, a87.publicKey)),
};

const cases = [];
const add = item => { assert(!cases.some(other => other.id === item.id), item.id); cases.push(item); };

// Verifier keys.
const readKey = (id, role, text, expected) => add({ id: 'tlog-vkey-' + id, kind: 'vkey', role, text, expected });
const upperID = text => text.replace(/\+([0-9a-f]{8})\+/, (_, id) => `+${id.toUpperCase()}+`);
const changeID = text => text.replace(/\+([0-9a-f])/, (_, digit) => '+' + (digit === '0' ? '1' : '0'));
const unusedBits = text => { assert(text.endsWith('=') && !text.endsWith('==')); const at = text.length - 2;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  return text.slice(0, at) + alphabet[alphabet.indexOf(text[at]) + 1] + '='; };
const material = text => text.split('+').slice(2).join('+');
assert(material(vkeys.a87).includes('+') || material(vkeys.b87).includes('+'));
readKey('log-ed25519', 'log', vkeys['log-ed'], 'VALID');
readKey('log-mldsa44', 'log', vkeys['log-44'], 'VALID');
readKey('log-mldsa87', 'log', vkeys['log-87'], 'VALID');
readKey('witness-mldsa87', 'witness', vkeys.a87, 'VALID');
readKey('witness-mldsa44', 'witness', vkeys.d44, 'VALID');
readKey('uppercase-id', 'witness', upperID(vkeys.d44), 'VALID');
readKey('witness-with-log-id', 'witness', vkeys['a87-log-form'], 'VERIFIER_KEY_ID');
readKey('log-with-hint', 'log', vkeys['log-87-with-hint'], 'VERIFIER_KEY_ID');
readKey('other-id', 'log', changeID(vkeys['log-ed']), 'VERIFIER_KEY_ID');
readKey('id-of-other-name', 'log', vkeys['log-ed'].replace(origin, otherName), 'VERIFIER_KEY_ID');
readKey('ed25519-witness', 'witness', vkeys['ed-type-01'], 'VERIFIER_KEY_UNSUPPORTED');
readKey('type-04-witness', 'witness', vkeys['ed-type-04'], 'VERIFIER_KEY_UNSUPPORTED');
readKey('type-04-log', 'log', vkeys['ed-type-04'], 'VERIFIER_KEY_UNSUPPORTED');
readKey('other-ff-identifier', 'log', typed(origin, Buffer.from('ff' + Buffer.from('example/other').toString('hex'), 'hex'), Buffer.alloc(32, 7)), 'VERIFIER_KEY_UNSUPPORTED');
readKey('ed25519-31-bytes', 'log', typed(origin, T01, edRaw.subarray(1)), 'VERIFIER_KEY');
readKey('mldsa44-key-under-mldsa87-type', 'log', typed(origin, T87, rawKey(log44)), 'VERIFIER_KEY');
readKey('type-byte-only', 'log', typed(origin, T06, Buffer.alloc(0)), 'VERIFIER_KEY');
readKey('no-key-material', 'log', `${origin}+00000000+`, 'VERIFIER_KEY');
readKey('one-plus', 'log', `${origin}+00000000`, 'VERIFIER_KEY');
readKey('empty-name', 'log', vkeys['log-ed'].slice(origin.length), 'VERIFIER_KEY');
readKey('name-with-space', 'log', 'log example' + vkeys['log-ed'].slice(origin.length), 'VERIFIER_KEY');
readKey('seven-digit-id', 'log', vkeys['log-ed'].replace(/\+([0-9a-f]{7})[0-9a-f]\+/, '+$1+'), 'VERIFIER_KEY');
readKey('unused-base64-bits', 'log', unusedBits(typed(origin, T06, rawKey(log44).subarray(0, 1312))), 'VERIFIER_KEY');
readKey('missing-padding', 'log', vkeys['log-44'].replace(/=+$/, ''), 'VERIFIER_KEY');

// Policy files.
const policy = (id, description, expected) => add({ id: 'tlog-policy-' + id, kind: 'policy', policy: description, expected });
const L = 'log <log-ed>', A = 'witness A <a87>', B = 'witness B <b87>', C = 'witness C <c87>', D = 'witness D <d44>', E = 'witness E <e44>';
const file = (...items) => ({ lines: items });
policy('single-witness', file(L, A, 'quorum A'), 'VALID');
policy('nested-groups', file(L, A, B, C, 'group X 2 A B C', D, E, 'group Y any D E', 'group Z all X Y', 'quorum Z'), 'VALID');
policy('quorum-none', file(L, 'quorum none'), 'VALID');
policy('no-log-line', file(A, 'quorum A'), 'VALID');
policy('whitespace-comments-empty-lines', file('# comment', ' \t# indented comment', '', ' \t ', ` \tlog\t <log-ed> \t`, 'witness\tA  <a87>\t', '\tquorum A '), 'VALID');
policy('urls-kept-as-text', file('log <log-ed> https://log.example/x', 'witness A <a87> not-a-url', 'quorum A'), 'VALID');
policy('unreferenced-witness-and-group', file(L, A, B, C, 'group X any B C', 'quorum A'), 'VALID');
policy('one-member-group', file(L, A, 'group X 1 A', 'quorum X'), 'VALID');
policy('lines-after-quorum', file(A, 'quorum A', L, B, 'group X any B'), 'VALID');
policy('logs-with-one-name', file(L, 'log <log-44>', 'log <log-87>', 'quorum none'), 'VALID');
policy('quorum-names-group-member', file(L, A, B, 'group X any A B', 'quorum A'), 'VALID');
policy('names-are-octets', file(L, 'witness K <a87>', 'witness \u00e2\u0084\u00aa <b87>', 'witness \u00ff <d44>', 'group X all K \u00e2\u0084\u00aa \u00ff', 'quorum X'), 'VALID');
policy('keyword-names', file(L, 'witness any <a87>', 'witness all <b87>', 'group log all any all', 'quorum log'), 'VALID');
policy('missing-final-newline', { lines: [L, 'quorum none'], end: '' }, 'TLOG_POLICY_ENCODING');
policy('crlf', { lines: [L + '\r', 'quorum none\r'] }, 'TLOG_POLICY_ENCODING');
policy('cr-in-comment', file('# a\rb', L, 'quorum none'), 'TLOG_POLICY_ENCODING');
policy('nul-in-comment', file('# \u0000', L, 'quorum none'), 'TLOG_POLICY_ENCODING');
policy('del-in-comment', file('# \u007f', L, 'quorum none'), 'TLOG_POLICY_ENCODING');
policy('empty-file', { lines: [], end: '' }, 'TLOG_POLICY_ENCODING');
policy('byte-order-mark', file('\u00ef\u00bb\u00bf' + L, 'quorum none'), 'TLOG_POLICY_SYNTAX');
policy('unknown-keyword', file(L, 'mirror A <a87>', 'quorum none'), 'TLOG_POLICY_SYNTAX');
policy('uppercase-keyword', file(L, 'Quorum none'), 'TLOG_POLICY_SYNTAX');
policy('comment-after-quorum-name', file(L, 'quorum none # comment'), 'TLOG_POLICY_SYNTAX');
policy('log-extra-field', file('log <log-ed> url extra', 'quorum none'), 'TLOG_POLICY_SYNTAX');
policy('witness-without-key', file(L, 'witness A', 'quorum A'), 'TLOG_POLICY_SYNTAX');
policy('group-without-member', file(L, A, 'group X any', 'quorum A'), 'TLOG_POLICY_SYNTAX');
policy('no-quorum', file(L, A), 'TLOG_POLICY_QUORUM');
policy('two-quorums', file(L, A, 'quorum A', 'quorum A'), 'TLOG_POLICY_QUORUM');
policy('threshold-zero', file(L, A, 'group X 0 A', 'quorum X'), 'TLOG_POLICY_THRESHOLD');
policy('threshold-above-members', file(L, A, B, 'group X 3 A B', 'quorum X'), 'TLOG_POLICY_THRESHOLD');
policy('threshold-leading-zero', file(L, A, 'group X 01 A', 'quorum X'), 'TLOG_POLICY_THRESHOLD');
policy('threshold-word', file(L, A, 'group X most A', 'quorum X'), 'TLOG_POLICY_THRESHOLD');
policy('quorum-before-definition', file(L, 'quorum A', A), 'TLOG_POLICY_NAME');
policy('member-before-definition', file(L, 'group X any A', A, 'quorum X'), 'TLOG_POLICY_NAME');
policy('group-in-itself', file(L, A, 'group X any A X', 'quorum X'), 'TLOG_POLICY_NAME');
policy('name-defined-twice', file(L, A, 'witness A <b87>', 'quorum A'), 'TLOG_POLICY_NAME');
policy('group-takes-witness-name', file(L, A, B, 'group A any B', 'quorum A'), 'TLOG_POLICY_NAME');
policy('member-twice-in-group', file(L, A, B, 'group X 2 A A B', 'quorum X'), 'TLOG_POLICY_NAME');
policy('member-of-two-groups', file(L, A, B, 'group X any A', 'group Y any A B', 'quorum Y'), 'TLOG_POLICY_NAME');
policy('witness-named-none', file(L, 'witness none <a87>', 'quorum none'), 'TLOG_POLICY_NAME');
policy('group-named-none', file(L, A, 'group none any A', 'quorum none'), 'TLOG_POLICY_NAME');
policy('none-as-member', file(L, A, 'group X any A none', 'quorum X'), 'TLOG_POLICY_NAME');
policy('type-04-witness', file(L, 'witness A <ed-type-04>', 'quorum A'), 'VERIFIER_KEY_UNSUPPORTED');
policy('type-04-unreferenced', file(L, A, 'witness B <ed-type-04>', 'quorum A'), 'VERIFIER_KEY_UNSUPPORTED');
policy('unsupported-key-in-malformed-policy', file(L, 'witness A <ed-type-04>', 'quorum B'), 'TLOG_POLICY_NAME');
policy('witness-with-log-id', file(L, 'witness A <a87-log-form>', 'quorum A'), 'VERIFIER_KEY_ID');
policy('log-with-hint', file('log <log-87-with-hint>', 'quorum none'), 'VERIFIER_KEY_ID');
policy('key-name-not-utf8', file(L, 'witness A \u00ff<a87>', 'quorum A'), 'VERIFIER_KEY');
policy('duplicate-log-key', file(L, 'log <log-ed-other-name>', 'quorum none'), 'TLOG_POLICY_DUPLICATE_KEY');
policy('duplicate-mldsa87-witness-key', file(L, A, 'witness B <a87-renamed>', 'quorum A'), 'TLOG_POLICY_DUPLICATE_KEY');
policy('duplicate-mldsa44-witness-key', file(L, D, 'witness B <d44-renamed>', 'quorum D'), 'TLOG_POLICY_DUPLICATE_KEY');
policy('mldsa44-key-in-both-roles', file('log <log-44>', 'witness A <log-44-as-witness>', 'quorum A'), 'TLOG_POLICY_KEY_ROLES');
policy('mldsa87-key-in-both-roles', file('log <log-87>', 'witness A <log-87-as-witness>', 'quorum A'), 'TLOG_POLICY_KEY_ROLES');
policy('two-mldsa44-logs-share-id', file('log <collide-44-a>', 'log <collide-44-b>', 'quorum none'), 'TLOG_POLICY_KEY_AMBIGUOUS');
policy('two-mldsa87-logs-share-id', file('log <collide-87-a>', 'log <collide-87-b>', 'quorum none'), 'TLOG_POLICY_KEY_AMBIGUOUS');
policy('mixed-logs-share-id', file('log <collide-mixed-44>', 'log <collide-mixed-87>', 'quorum none'), 'TLOG_POLICY_KEY_AMBIGUOUS');
policy('log-and-witness-share-id', file('log <collide-44-a>', 'witness A <collide-44-b>', 'quorum A'), 'TLOG_POLICY_KEY_AMBIGUOUS');
policy('64-logs', file({ fillLogs: 64 }, 'quorum none'), 'VALID');
policy('65-logs', file({ fillLogs: 65 }, 'quorum none'), 'TLOG_POLICY_LIMIT');
policy('64-witnesses', file({ fillWitnesses: 64 }, 'quorum fill63'), 'VALID');
policy('65-witnesses', file({ fillWitnesses: 65 }, 'quorum fill63'), 'TLOG_POLICY_LIMIT');
policy('65-groups', file(L, A, { chain: 65, first: 'A' }, 'quorum chain63'), 'TLOG_POLICY_LIMIT');
policy('1048576-bytes', { lines: [L, 'quorum none'], padTo: 1048576 }, 'VALID');
policy('1048577-bytes', { lines: [L, 'quorum none'], padTo: 1048577 }, 'TLOG_POLICY_ENCODING');

// Checkpoints under a policy.
const check = (id, description, noteLines, expected, { counted = [], notCounted = [], body = 'none', ...settings } = {}) =>
  add({ id: 'tlog-policy-checkpoint-' + id, kind: 'checkpoint', policy: description,
    note: { body, lines: noteLines, ...(settings.unknownLines ? { unknownLines: settings.unknownLines } : {}) },
    settings: { at: settings.at ?? at, ...(settings.maxAge === undefined ? {} : { maxAge: settings.maxAge }),
      ...(settings.maxFutureSkew === undefined ? {} : { maxFutureSkew: settings.maxFutureSkew }) }, expected, counted, notCounted });
const oneA = file(L, A, 'quorum A'), twoOfThree = file(L, A, B, D, 'group X 2 A B D', 'quorum X');
const nested = file(L, A, B, C, 'group X 2 A B C', D, E, 'group Y any D E', 'group Z all X Y', 'quorum Z');
const none = file(L, 'quorum none');
const ed = 'ed25519-none';
const NOT_MET = 'TLOG_POLICY_QUORUM_NOT_MET', BAD_W = 'TLOG_POLICY_WITNESS_SIGNATURE', BAD_L = 'TLOG_POLICY_LOG_SIGNATURE';
const NO_L = 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED';
check('one-witness', oneA, [ed, 'a87'], 'VALID', { counted: ['A'] });
check('witness-line-before-log-line', oneA, ['a87', ed], 'VALID', { counted: ['A'] });
check('two-of-three-mixed', twoOfThree, [ed, 'a87', 'd44'], 'VALID', { counted: ['A', 'D'] });
check('three-of-three-listed', twoOfThree, [ed, 'a87', 'b87', 'd44'], 'VALID', { counted: ['A', 'B', 'D'] });
check('one-of-three', twoOfThree, [ed, 'd44'], NOT_MET, { counted: ['D'] });
check('no-witness-line', oneA, [ed], NOT_MET);
check('nested-groups-met', nested, [ed, 'a87', 'c87', 'e44'], 'VALID', { counted: ['A', 'C', 'E'] });
check('nested-inner-group-short', nested, [ed, 'a87', 'd44', 'e44'], NOT_MET, { counted: ['A', 'D', 'E'] });
check('nested-second-group-missing', nested, [ed, 'a87', 'b87', 'c87'], NOT_MET, { counted: ['A', 'B', 'C'] });
check('64-nested-groups', file(L, A, { chain: 64, first: 'A' }, 'quorum chain63'), [ed, 'a87'], 'VALID', { counted: ['A'] });
check('64-nested-groups-without-witness', file(L, A, { chain: 64, first: 'A' }, 'quorum chain63'), [ed], NOT_MET);
check('same-witness-under-two-ids', twoOfThree, [ed, 'a87', 'a87-under-log-id'], NOT_MET, { counted: ['A'] });
check('same-witness-line-twice', twoOfThree, [ed, 'a87', 'a87-old'], 'CHECKPOINT_DUPLICATE_SIGNATURE');
check('quorum-none', none, [ed], 'VALID');
check('quorum-none-without-log-line', none, ['a87'], NO_L);
check('quorum-none-listed-witness-bad', file(L, A, 'quorum none'), [ed, 'a87-bad'], BAD_W);
check('unreferenced-witness-reported', file(L, A, B, 'quorum A'), [ed, 'a87', 'b87'], 'VALID', { counted: ['A', 'B'] });
check('unreferenced-witness-does-not-count', file(L, A, B, 'quorum A'), [ed, 'b87'], NOT_MET, { counted: ['B'] });
check('unreferenced-witness-bad', file(L, B, A, 'quorum B'), [ed, 'b87', 'a87-bad'], BAD_W);
check('unlisted-witness-bad-ignored', file(L, B, 'quorum B'), [ed, 'b87', 'a87-bad'], 'VALID', { counted: ['B'] });
check('mldsa87-witness-bad', twoOfThree, [ed, 'b87', 'd44', 'a87-bad'], BAD_W);
check('mldsa44-witness-bad', twoOfThree, [ed, 'a87', 'b87', 'd44-bad'], BAD_W);
check('mldsa87-witness-short', twoOfThree, [ed, 'b87', 'd44', 'a87-short'], BAD_W);
check('mldsa44-witness-short', twoOfThree, [ed, 'a87', 'b87', 'd44-short'], BAD_W);
check('mldsa87-witness-time-zero', twoOfThree, [ed, 'b87', 'd44', 'a87-zero'], BAD_W);
check('mldsa44-witness-time-zero', twoOfThree, [ed, 'a87', 'b87', 'd44-zero'], BAD_W);
check('stale-and-bad-witness', twoOfThree, [ed, 'b87', 'd44', 'a87-old-bad'], BAD_W, { maxAge: 100 });
check('no-max-age-old-counted', oneA, [ed, 'a87-old'], 'VALID', { counted: ['A'] });
check('at-max-age', oneA, [ed, 'a87-old'], 'VALID', { maxAge: 1000, counted: ['A'] });
check('over-max-age', oneA, [ed, 'a87-old'], NOT_MET, { maxAge: 999, notCounted: [['A', 'STALE']] });
check('stale-does-not-block-others', twoOfThree, [ed, 'a87-old', 'b87', 'd44'], 'VALID', { maxAge: 100, counted: ['B', 'D'], notCounted: [['A', 'STALE']] });
check('stale-not-counted-to-quorum', twoOfThree, [ed, 'a87', 'd44-old'], NOT_MET, { maxAge: 100, counted: ['A'], notCounted: [['D', 'STALE']] });
check('at-future-skew-limit', oneA, [ed, 'a87-skew-limit'], 'VALID', { counted: ['A'] });
check('over-future-skew', oneA, [ed, 'a87-future'], NOT_MET, { notCounted: [['A', 'FUTURE']] });
check('future-does-not-block-others', twoOfThree, [ed, 'a87-future', 'b87', 'd44'], 'VALID', { counted: ['B', 'D'], notCounted: [['A', 'FUTURE']] });
check('future-and-stale-reported', file(L, A, D, B, 'quorum B'), [ed, 'a87-old', 'b87', 'd44-future'], 'VALID', { maxAge: 100, counted: ['B'], notCounted: [['A', 'STALE'], ['D', 'FUTURE']] });
check('wider-skew-counts-future', oneA, [ed, 'a87-future'], 'VALID', { maxFutureSkew: 31, counted: ['A'] });
check('max-age-zero', oneA, [ed, 'a87'], 'VALID', { at: Number(witnessTime), maxAge: 0, counted: ['A'] });
const logs = (...ids) => file(...ids.map(id => `log <${id}>`), A, 'quorum A');
check('mldsa44-log', logs('log-44'), ['mldsa44-valid', 'a87'], 'VALID', { counted: ['A'] });
check('mldsa87-log', logs('log-87'), ['mldsa87-valid', 'a87'], 'VALID', { counted: ['A'] });
check('any-one-of-three-logs', logs('log-ed', 'log-44', 'log-87'), ['mldsa87-valid', 'a87'], 'VALID', { counted: ['A'] });
check('three-logs-all-signed', logs('log-ed', 'log-44', 'log-87'), [ed, 'mldsa44-valid', 'mldsa87-valid', 'a87'], 'VALID', { counted: ['A'] });
check('second-log-bad', logs('log-ed', 'log-44'), [ed, 'mldsa44-bit-flip', 'a87'], BAD_L);
check('mldsa87-log-short', logs('log-87'), ['mldsa87-one-byte-short', 'a87'], BAD_L);
check('ed25519-log-bad', oneA, ['ed25519-bad', 'a87'], BAD_L);
check('mldsa44-log-time-zero', logs('log-44'), ['mldsa44-timestamp-zero', 'a87'], BAD_L);
check('mldsa44-log-future', logs('log-44'), ['mldsa44-timestamp-future', 'a87'], BAD_L, { at: 1700000000 });
check('max-age-does-not-apply-to-log', logs('log-44'), ['mldsa44-valid', 'a87'], 'VALID', { maxAge: 50, counted: ['A'] });
check('unlisted-log-ignored', logs('log-ed'), ['mldsa44-valid', 'a87'], NO_L);
check('log-of-other-origin', logs('log-ed-other-name'), ['ed25519-other-name', 'a87'], NO_L);
check('log-of-other-origin-beside-origin-log', logs('log-ed-other-name', 'log-87'), ['ed25519-other-name', 'mldsa87-valid', 'a87'], 'VALID', { counted: ['A'] });
check('policy-without-log', file(A, 'quorum A'), [ed, 'a87'], 'TLOG_POLICY_NO_LOG');
check('extension-line-ed25519-log', oneA, ['ed25519-one', 'a87'], 'VALID', { body: 'one', counted: ['A'] });
check('extension-line-mldsa87-log-only', logs('log-87'), ['mldsa87-valid', 'a87'], NO_L, { body: 'one' });
check('64-signature-lines', oneA, [ed, 'a87'], 'VALID', { unknownLines: 62, counted: ['A'] });
check('65-signature-lines', oneA, [ed, 'a87'], 'CHECKPOINT_SIGNATURE_LIMIT', { unknownLines: 63 });

const vector = {
  schemaVersion: 1,
  scope: 'Verifier keys, tlog-policy files and offline checkpoint verification under a witness quorum',
  source: { policy: 'c2spPolicy', signedNote: 'c2spNote', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors: { 'vectors/extension-log-line.json': sha(sourceBytes), 'vectors/mldsa-key-id-collision.json': sha(collisionBytes) },
  origin, size: Number(size), rootHex: source.rootHex, defaultMaxFutureSkew: 30, bodies, vkeys, lines, cases,
};
for (const item of cases) {
  const counting = countingForCase(item.id);
  let outcome = 'VALID', result, error;
  try {
    if (item.kind === 'vkey') parseVerifierKey(item.text, item.role);
    else {
      const bytes = expandPolicy(vkeys, item.policy);
      item.policySha256 = sha(bytes);
      const parsed = parseTlogPolicy(bytes, counting);
      if (item.kind === 'checkpoint') {
        const note = expandNote(vector, item.note);
        item.noteSha256 = sha(note);
        result = verifyCheckpointPolicy(note, parsed, item.settings);
      }
    }
  } catch (caught) { error = caught; outcome = caught.code ?? String(caught); }
  assert.equal(outcome, item.expected, item.id);
  if (item.kind !== 'checkpoint') continue;
  const reported = result ?? error;
  if (result || outcome === 'TLOG_POLICY_QUORUM_NOT_MET') removeCountMarker(reported, counting);
  if (result) item.result = describeResult(result);
  const names = list => (list ?? []).map(entry => entry.name.toString('latin1'));
  assert.deepEqual(names(reported.witnesses), item.counted, item.id);
  assert.deepEqual((reported.notCounted ?? []).map(entry => [entry.name.toString('latin1'), entry.reason]), item.notCounted, item.id);
}
writeFileSync(new URL('../vectors/tlog-policy.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('tlog-policy vectors', cases.length);
