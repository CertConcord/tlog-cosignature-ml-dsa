// Freeze the steps in which a log or a witness changes to a new ML-DSA-87 key. The
// old log signature (Ed25519), one new log signature and the old witness signature
// (ML-DSA-44) are stored lines of vectors/tlog-policy.json. New signatures are
// ML-DSA-87 only.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { logSets as signed, runCase, verifierKey } from '../reference/key-rotation-fixtures.mjs';
import { tlogLeafHash } from '../reference/tlog-proof.mjs';

const sha = data => createHash('sha256').update(data).digest();
const sourceBytes = readFileSync(new URL('../vectors/tlog-policy.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const prefixes = { 1: ['ed25519', '302a300506032b6570032100'], 6: ['ml-dsa-44', '30820532300b0609608648016503040311038205' + '2100'] };
const at = 1700000100, time = 1700000000;

function storedKey(id, role) {
  const [name, , material] = source.vkeys[id].split(/\+(.*?)\+(.*)/s);
  const bytes = Buffer.from(material, 'base64');
  const [algorithm, prefix, raw] = bytes[0] === 0xff
    ? ['ml-dsa-87', '30820a32300b060960864801650304031303820a2100', bytes.subarray(-2592)] : [...prefixes[bytes[0]], bytes.subarray(1)];
  const key = { role, name, algorithm, spkiHex: prefix + raw.toString('hex') };
  assert.equal(verifierKey(key), source.vkeys[id], id);
  return key;
}
const generated = {};
function newKey(id, role, name) {
  generated[id] = generateKeyPairSync('ml-dsa-87');
  return { role, name, algorithm: 'ml-dsa-87', spkiHex: generated[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}

const records = Object.fromEntries(['a', 'b', 'x'].map(id => [id, `certconcord-key-rotation-record-${id}`]));
const leaf = Object.fromEntries(Object.entries(records).map(([id, text]) => [id, tlogLeafHash(Buffer.from(text, 'ascii'))]));
const node = (left, right) => sha(Buffer.concat([Buffer.from([1]), left, right])).toString('hex');
const rotation = 'log.example/rotation', oldWitness = storedKey('d44', 'witness');
const vector = {
  schemaVersion: 1,
  scope: 'A log or a witness that changes from an old key to a new ML-DSA-87 key under one name',
  source: { checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote', witness: 'c2spWitness', policy: 'c2spPolicy', proof: 'c2spProof' },
  sourceVectors: { 'vectors/tlog-policy.json': sha(sourceBytes).toString('hex') },
  sourceLines: { 'log-old': 'ed25519-none', 'log-new': 'mldsa87-valid', 'witness-old': 'd44', 'other-witness': 'b87' },
  at, maxFutureSkew: 30, records,
  checkpoints: {
    // One log whose keys change, then one log with two histories: b follows a, and x replaces a.
    one: { origin: source.origin, size: source.size, rootHex: source.rootHex },
    first: { origin: rotation, size: 1, rootHex: leaf.a.toString('hex') },
    next: { origin: rotation, size: 2, rootHex: node(leaf.a, leaf.b) },
    'other-first': { origin: rotation, size: 1, rootHex: leaf.x.toString('hex') },
    'other-next': { origin: rotation, size: 2, rootHex: node(leaf.x, leaf.b) },
  },
  keys: {
    'log-old': storedKey('log-ed', 'log'), 'log-new': storedKey('log-87', 'log'), 'rotation-log': newKey('rotation-log', 'log', rotation),
    'witness-old': oldWitness, 'witness-new': newKey('witness-new', 'witness', oldWitness.name), 'other-witness': storedKey('b87', 'witness'),
  },
  lines: {},
  cases: [],
};
for (const [id, line] of Object.entries(vector.sourceLines)) vector.lines[id] = { key: id, checkpoint: 'one', text: source.lines[line] };
const addLine = (id, key, checkpoint, timestamp) => {
  const { name, role } = vector.keys[key], { origin, size, rootHex } = vector.checkpoints[checkpoint];
  const { publicKey, privateKey } = generated[key];
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) }),
    { key: privateKey, context: Buffer.alloc(0) });
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const identifier = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, publicKey);
  vector.lines[id] = { key, checkpoint, text: `\u2014 ${name} ${Buffer.concat([identifier, stamp, signature]).toString('base64')}\n` };
};
addLine('witness-new', 'witness-new', 'one', at);
addLine('witness-new-next', 'witness-new', 'next', at);
for (const checkpoint of ['next', 'other-first', 'other-next']) addLine(`log-${checkpoint}`, 'rotation-log', checkpoint, time);

const add = async (id, item, expected, extra = {}) => {
  const definition = { id: 'key-rotation-' + id, ...item };
  const outcome = await runCase(vector, definition);
  assert.deepEqual(outcome, { ...outcome, expected, ...extra }, id);
  assert(!vector.cases.some(other => other.id === definition.id), id);
  vector.cases.push({ ...definition, ...outcome });
};

// A log changes its key. The witness and the monitors change what they admit later.
const refused = 'MONITOR_LOG_SIGNATURE';
const kept = { 'old/old': 'old', 'old/both': 'old', 'both/old': 'old', 'both/both': 'both', 'both/new': 'new', 'new/both': 'new', 'new/new': 'new' };
for (const signs of Object.keys(signed)) for (const admits of Object.keys(signed)) {
  const lines = kept[`${signs}/${admits}`];
  await add(`log-signs-${signs}-witness-admits-${admits}`, { entry: 'processAddCheckpoint', checkpoint: 'one', lines: signed[signs], old: 0, proof: [],
    witness: 'witness-new', admittedLogs: signed[admits], state: null, reply: 'witness-new' },
  lines ? 'HTTP_200' : 'HTTP_403', lines ? { signerCalls: 1, monitors: { old: lines === 'new' ? refused : 'VALID',
    both: 'VALID', new: lines === 'old' ? refused : 'VALID' } } : { signerCalls: 0 });
}
const logPolicy = admits => [...signed[admits].map(id => `log <${id}>`), 'witness A <witness-new>', 'quorum A'];
for (const [signs, admits, expected] of [['old', 'both', 'VALID'], ['old', 'new', 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED'], ['both', 'old', 'VALID'], ['both', 'new', 'VALID']])
  await add(`policy-log-signs-${signs}-policy-lists-${admits}`, { entry: 'verifyCheckpointPolicy', checkpoint: 'one',
    lines: [...signed[signs], 'witness-new'], policy: logPolicy(admits) }, expected);
for (const [signs, admits, expected] of [['old', 'both', 'VALID'], ['old', 'new', 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED']])
  await add(`proof-log-signs-${signs}-policy-lists-${admits}`, { entry: 'verifyTlogProof', checkpoint: 'one',
    lines: [...signed[signs], 'witness-new'], policy: logPolicy(admits) }, expected);

// A witness changes its key under one key name. A policy lists the two keys as two witnesses.
const listed = ['log <log-new>', 'witness A-old <witness-old>', 'witness A-new <witness-new>', 'witness B <other-witness>'];
const flat = [...listed, 'group Q 2 A-old A-new B', 'quorum Q'];
const nested = [...listed, 'group A any A-old A-new', 'group Q 2 A B', 'quorum Q'];
const single = key => ['log <log-new>', `witness A <witness-${key}>`, 'witness B <other-witness>', 'group Q 2 A B', 'quorum Q'];
const unmet = 'TLOG_POLICY_QUORUM_NOT_MET';
for (const [id, policy, witnesses, expected, counted] of [
  ['flat-group-two-keys-of-one-witness', flat, ['witness-old', 'witness-new'], 'VALID', ['A-old', 'A-new']],
  ['any-group-two-keys-of-one-witness', nested, ['witness-old', 'witness-new'], unmet, ['A-old', 'A-new']],
  ['any-group-both-keys-and-other-witness', nested, ['witness-old', 'witness-new', 'other-witness'], 'VALID', ['A-old', 'A-new', 'B']],
  ['any-group-old-key-and-other-witness', nested, ['witness-old', 'other-witness'], 'VALID', ['A-old', 'B']],
  ['any-group-new-key-and-other-witness', nested, ['witness-new', 'other-witness'], 'VALID', ['A-new', 'B']],
  ['policy-lists-new-old-key-signs', single('new'), ['witness-old', 'other-witness'], unmet, ['B']],
  ['policy-lists-old-new-key-signs', single('old'), ['witness-new', 'other-witness'], unmet, ['B']],
]) await add(`witness-${id}`, { entry: 'verifyCheckpointPolicy', checkpoint: 'one', lines: ['log-new', ...witnesses], policy }, expected, { counted });
for (const signs of ['old', 'new']) for (const admits of ['old', 'new'])
  await add(`monitor-witness-signs-${signs}-admits-${admits}`, { entry: 'getMonitorCheckpoint', checkpoint: 'one', lines: ['log-new', `witness-${signs}`],
    witness: `witness-${admits}`, admittedLogs: ['log-new'] }, signs === admits ? 'VALID' : 'MONITOR_WITNESS_SIGNATURE');

// The new key continues the state stored for the witness name, here { first, time }.
const state = { checkpoint: 'first', timestamp: time };
const request = (checkpoint, old, proof, stored = state) => ({ entry: 'processAddCheckpoint', checkpoint, lines: [`log-${checkpoint}`], old, proof,
  witness: 'witness-new', admittedLogs: ['rotation-log'], state: stored, reply: 'witness-new-next' });
const proof = [leaf.b.toString('hex')], silent = { signerCalls: 0 };
await add('state-continues', request('next', 1, proof), 'HTTP_200', { signerCalls: 1, previous: { size: 1, rootHex: vector.checkpoints.first.rootHex, timestamp: time } });
await add('state-refuses-conflicting-larger-tree', request('other-next', 1, proof), 'HTTP_422', silent);
await add('state-refuses-other-root-at-same-size', request('other-first', 1, []), 'HTTP_422', silent);
await add('state-refuses-old-size-zero', request('other-first', 0, []), 'HTTP_409', { ...silent, body: '1\n' });
await add('state-refuses-earlier-time', request('next', 1, proof, { ...state, timestamp: at + 1 }), 'ADD_CHECKPOINT_CLOCK', silent);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/key-rotation.json', import.meta.url), text);
console.log('key rotation vectors', vector.cases.length, createHash('sha256').update(text).digest('hex'));
for (const item of vector.cases) console.log(item.id, item.expected, JSON.stringify(item.monitors ?? item.counted ?? ''));
