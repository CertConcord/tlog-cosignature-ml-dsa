// Values that no text can show, for one part of a joined condition each. Without this part the
// call accepts the value, gives another error, or reports an aborted request as a fault.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { admitPreviousKey, processAddCheckpoint, processAddCheckpointBytes, processMonitorCheckpoint, parseAddCheckpointRequest } from './add-checkpoint.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { verifyConsistency } from './consistency.mjs';
import { isMlDsa44Key, mlDsa87KeyID, selectMlDsa87Key, subtreeInput, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { processSignSubtree } from './http.mjs';
import { snapshotLogKeys } from './log-keys.mjs';
import { c2spNameBytes } from './name.mjs';
import { collectSubtreeSignatures, verifySubtreeSignatures } from './subtree-collect.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { formatTlogProof } from './tlog-proof.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { assertCheckpointLogSignature, encodeSubtreeRequest, encodeSubtreeResponse, parseSubtreeRequest, parseSubtreeResponse, validSubtreeProof } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const witness = generateKeyPairSync('ml-dsa-87'), log = generateKeyPairSync('ml-dsa-87'), ed25519 = generateKeyPairSync('ed25519').publicKey;
const name = 'witness.example/parts', origin = 'log.example/parts', at = 5;
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const signer = ({ privateKey }) => input => sign(null, input, { key: privateKey, context: Buffer.alloc(0) });
const unused = () => assert.fail('must not be called');
const throwsCode = (call, code) => assert.throws(call, error => error.code === code);
const rejectsCode = (call, code) => assert.rejects(call, error => error.code === code);
const octets = buffer => new Uint8Array(buffer);
// Has the prototype and a length of a Buffer, but no octets.
const imitation = length => Object.defineProperty(Object.create(Buffer.prototype), 'length', { value: length });
// A function with the members of an object, and an object with the slots of a list.
const callable = members => Object.defineProperties(() => {}, Object.getOwnPropertyDescriptors(members));
const listLike = (...items) => ({ length: items.length, ...items });

const leaves = ['a', 'b'].map(text => sha256(Buffer.from([0]), Buffer.from(text))), empty = sha256();
const roots = [empty, leaves[0], sha256(Buffer.from([1]), ...leaves)], root = roots[1], hash = Buffer.alloc(32, 1);
const readFile = path => { const width = Number(path.split('.p/')[1]); return path.includes('entries') ? Buffer.from([0, 1, 97, 0, 1, 98]).subarray(0, 3 * width) : Buffer.concat(leaves.slice(0, width)); };
const time = Buffer.from('0000000000000005', 'hex');
const line = (keyName, keyID, pair, size) => `\u2014 ${keyName} ${Buffer.concat([keyID, time,
  signer(pair)(subtreeInput({ name: keyName, origin, start: 0n, end: BigInt(size), root: roots[size], timestamp: 5n }))]).toString('base64')}\n`;
const logLine = size => line(origin, mlDsa87C2spKeyID(origin, log.publicKey), log, size);
const witnessLine = size => line(name, mlDsa87KeyID(name, witness.publicKey), witness, size);
const note = (size, ...lines) => `${origin}\n${size}\n${roots[size].toString('base64')}\n\n${lines.map(make => make(size)).join('')}`;
const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, log.publicKey)}\nwitness w ${mlDsa87WitnessVerifierKey(name, witness.publicKey)} http://127.0.0.1:1\nquorum w\n`));
const logKeys = () => [{ name: origin, publicKey: log.publicKey }];

const settings = extra => ({ name, publicKey: witness.publicKey, at, logKeys, latest: () => ({ size: 0n, root: empty, timestamp: 0n }), sign: signer(witness), ...extra });
const request = `old 0\n\n${note(1, logLine)}`;
test('add-checkpoint: the good request', () => assert.equal(processAddCheckpoint(request, settings()).status, 200));
test('add-checkpoint: a Uint8Array as the stored root', () => {
  const latest = value => ({ latest: () => ({ size: 1n, root: value, timestamp: 3n }) });
  assert.equal(processAddCheckpoint(request, settings(latest(root))).status, 409);
  throwsCode(() => processAddCheckpoint(request, settings(latest(octets(root)))), 'ADD_CHECKPOINT_POLICY');
});
test('add-checkpoint: a Uint8Array as the signature', () =>
  throwsCode(() => processAddCheckpoint(request, settings({ sign: input => octets(signer(witness)(input)) })), 'ADD_CHECKPOINT_SIGNER_SIGNATURE'));
test('add-checkpoint: a Buffer as the request text', () => throwsCode(() => parseAddCheckpointRequest(Buffer.from(request)), 'ADD_CHECKPOINT_REQUEST'));
test('add-checkpoint: a function as the previous key', () => {
  const previous = { publicKey: log.publicKey, sign: unused };
  assert.equal(admitPreviousKey(name, witness.publicKey, previous).signatureLength, 4627);
  throwsCode(() => admitPreviousKey(name, witness.publicKey, callable(previous)), 'ADD_CHECKPOINT_POLICY');
});
for (const [title, extra] of [['no log keys', { logKeys: undefined }], ['no latest state', { latest: undefined }], ['no signer', { sign: undefined }], ['a time of 1.5', { at: 1.5 }]])
  test(`add-checkpoint: ${title} and text as the bytes`, () => throwsCode(() => processAddCheckpointBytes('x', settings(extra)), 'ADD_CHECKPOINT_POLICY'));
test('monitor request: a number as the stored note', () => throwsCode(() => processMonitorCheckpoint(`${'0'.repeat(64)}/checkpoint`, () => 5), 'MONITOR_POLICY'));

test('consistency: Uint8Arrays as the roots', () => assert.equal(verifyConsistency(1n, 1n, octets(hash), octets(hash), []), false));
test('consistency: a number as the old size', () => assert.equal(verifyConsistency(1, 2n, hash, hash, [hash]), false));
test('consistency: a number as the new size', () => assert.equal(verifyConsistency(0n, 5, empty, hash, []), false));
test('consistency: an object with a length as the proof', () => assert.equal(verifyConsistency(1n, 1n, hash, hash, listLike()), false));

test('ML-DSA-44 key: a private key', () => assert.equal(isMlDsa44Key(generateKeyPairSync('ml-dsa-44').privateKey), true));
const candidate = { name, publicKey: witness.publicKey }, hint = mlDsa87KeyID(name, witness.publicKey), select = list => selectMlDsa87Key(name, hint, list);
const accessor = key => Object.defineProperty({ name }, 'publicKey', { get: () => key, enumerable: true });
test('key candidates: the good candidate', () => assert.equal(select([candidate]).type, 'public'));
test('key candidates: a Uint8Array as the hint', () => throwsCode(() => selectMlDsa87Key(name, octets(hint), [candidate]), 'NOTE_KEY_ID'));
for (const [title, list] of [['an object with a length', listLike(candidate)], ['a function as a candidate', [callable(candidate)]], ['null as a candidate', [null]],
  ['a candidate without a key', [{ name }]], ['two candidates with a getter for the key', [accessor(witness.publicKey), accessor(log.publicKey)]]])
  test(`key candidates: ${title}`, () => throwsCode(() => select(list), 'NOTE_KEY_CANDIDATES'));

const context = { name, origin, start: 0n, end: 1n, root, timestamp: 0n };
test('signed input: a Uint8Array as the root', () => throwsCode(() => subtreeInput({ ...context, root: octets(root) }), 'SUBTREE_CONTEXT'));
test('ML-DSA-87 signature: a Uint8Array and an imitation of a Buffer', () => {
  const signature = signer(witness)(subtreeInput(context)), verify = value => verifyCosignature(context, value, witness.publicKey);
  assert.deepEqual([signature, octets(signature), imitation(4627)].map(verify), [true, false, false]);
});
test('ML-DSA-44 signature: a Uint8Array and an imitation of a Buffer', () => {
  // The witness line of a merged vector.
  const vector = JSON.parse(readFileSync(new URL('../vectors/mldsa44-verify-only.json', import.meta.url))), { spkiHex, keyIDHex } = vector.keys.witness44;
  const lines = Object.values(vector.wires).flatMap(({ utf8Hex }) => Buffer.from(utf8Hex, 'hex').toString().split('\n')).filter(text => text.startsWith(`\u2014 ${vector.witnessName} `));
  const key = createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });
  const cosignature = { name: vector.witnessName, origin: vector.origin, start: 0n, end: BigInt(vector.size), root: Buffer.from(vector.rootHex, 'hex'), timestamp: BigInt(vector.witnessTimestamp) };
  const verify = value => verifyMlDsa44Cosignature(cosignature, value, key);
  const signature = lines.map(text => Buffer.from(text.split(' ')[2], 'base64')).filter(bytes => bytes.subarray(0, 4).toString('hex') === keyIDHex).map(bytes => Buffer.from(bytes.subarray(12))).find(verify);
  assert.deepEqual([signature, octets(signature), imitation(2420)].map(verify), [true, false, false]);
});

test('sign-subtree: no originKnown and a bad request', () => throwsCode(() => processSignSubtree('x', { name, publicKey: witness.publicKey, at, sign: unused }), 'SUBTREE_POLICY'));
const entry = { name: origin, publicKey: ed25519 };
test('log keys: an object with a length', () => throwsCode(() => snapshotLogKeys(listLike(entry), 'CALLER_CODE'), 'CALLER_CODE'));
test('log keys: a function as an entry', () => throwsCode(() => snapshotLogKeys([callable(entry)], 'CALLER_CODE'), 'CALLER_CODE'));
test('name: undefined', () => assert.equal(c2spNameBytes(undefined), null));

const encode = extra => encodeSubtreeRequest({ checkpoint: note(1, witnessLine), start: 0n, end: 1n, root, proof: [], ...extra });
test('subtree request: the good fields', () => assert.equal(parseSubtreeRequest(encode()).end, 1n));
for (const [title, extra, code] of [['a Uint8Array as the root', { root: octets(root) }, 'SUBTREE_REQUEST'], ['an object with a length as the proof', { proof: listLike() }, 'SUBTREE_REQUEST'],
  ['an end that is no safe integer', { end: 2 ** 60 }, 'SUBTREE_RANGE']]) test(`subtree request: ${title}`, () => throwsCode(() => encode(extra), code));
test('subtree request: a Buffer as the text', () => throwsCode(() => parseSubtreeRequest(Buffer.from(encode())), 'SUBTREE_REQUEST'));
test('subtree response: a Buffer as the text', () => throwsCode(() => parseSubtreeResponse(Buffer.from(encodeSubtreeResponse(Buffer.alloc(4627)))), 'SUBTREE_RESPONSE_ENCODING'));
test('subtree response: a Uint8Array and an imitation of a Buffer', () => {
  for (const value of [octets(Buffer.alloc(4627)), imitation(4627)]) throwsCode(() => encodeSubtreeResponse(value), 'SUBTREE_SIGNATURE_LENGTH');
});
test('subtree proof: no subtree root', () => assert.equal(validSubtreeProof({ start: 0n, end: 0n, root: undefined, proof: [] }, { size: 1n, root }), false));
test('subtree proof: no checkpoint root', () => assert.equal(validSubtreeProof({ start: 0n, end: 1n, root, proof: [] }, { size: 1n, root: undefined }), false));
test('checkpoint: a Uint8Array as the ID of the log key', () => {
  const keyID = mlDsa87C2spKeyID(origin, log.publicKey), checkpoint = note(1, logLine);
  assert.equal(assertCheckpointLogSignature(checkpoint, { name: origin, keyID }).size, 1n);
  throwsCode(() => assertCheckpointLogSignature(checkpoint, { name: origin, keyID: octets(keyID) }), 'CHECKPOINT_LOG_KEY');
});
test('proof file: an object with a length as the proof', () => throwsCode(() => formatTlogProof({ index: 0n, proof: listLike(), checkpoint: note(1, logLine) }), 'TLOG_PROOF_HASH'));

// A caller can abort with any reason. One with a code of the clients is no answer of a witness.
const abortedWith = code => { const abort = new AbortController(); abort.abort(Object.assign(new Error(code), { code })); return abort.signal; };
const collect = extra => collectSubtreeSignatures(note(2, logLine, witnessLine), policy, { start: 1n, end: 2n, clock: () => at, readTile: readFile, signal: new AbortController().signal, ...extra });
const resultsOf = async call => (await call).witnesses.map(({ result }) => result);
for (const code of ['SUBTREE_HTTP_URL', 'SUBTREE_HTTP_STATUS']) test(`collect subtree signatures: aborted with ${code}`, async () => {
  // The clock is read a second time just before the request.
  const abort = new AbortController();
  let reads = 0;
  const clock = () => { if (reads++ === 1) abort.abort(Object.assign(new Error(code), { code })); return at; };
  assert.deepEqual(await resultsOf(collect({ signal: abort.signal, clock })), ['WITNESS_ABORTED']);
});
test('collect subtree signatures: a clock that gives 5.5', () => rejectsCode(collect({ clock: () => 5.5 }), 'SUBTREE_COLLECT_CLOCK'));
test('subtree signatures: a number as the key ID', () =>
  throwsCode(() => verifySubtreeSignatures({ origin, start: 0n, end: 2n, root: roots[2] }, [{ keyName: 'x', keyIDHex: 12345678, signature: null }], policy), 'SUBTREE_SIGNATURES_INPUT'));
const lines = extra => collectWitnessLines(note(2, logLine), policy, { clock: () => at, readTile: readFile, signal: new AbortController().signal, ...extra });
test('collect witness lines: aborted with ADD_CHECKPOINT_HTTP_STATUS', async () => assert.deepEqual(await resultsOf(lines({ signal: abortedWith('ADD_CHECKPOINT_HTTP_STATUS') })), ['WITNESS_ABORTED']));
test('collect witness lines: a future skew of 1.5', () => rejectsCode(lines({ maxFutureSkew: 1.5 }), 'WITNESS_COLLECT_SETTINGS'));
test('compare witness views: aborted with MONITOR_HTTP_STATUS', async () => assert.deepEqual(await resultsOf(compareWitnessViews(note(2, logLine, witnessLine), policy,
  { prefixes: new Map([['w', 'http://127.0.0.1:1/']]), clock: () => at, readTile: readFile, signal: abortedWith('MONITOR_HTTP_STATUS') })), ['WITNESS_ABORTED']));

async function append(extra, methods) {
  let state = null;
  const store = { read: () => state, readFile: () => null, replace: (_, next) => { state = next; return true; }, writeFile: () => true, publish: () => true, ...methods };
  try { return (await commitAppend([Buffer.from('a')], { origin, publicKey: log.publicKey, sign: signer(log), clock: () => at, ...extra }, store)).size; } catch (error) {
    if (typeof error?.code !== 'string') throw error;
    return { ...error };
  }
}
test('append: the good call', async () => assert.equal(await append(), 1n));
test('append: a function as the previous key', async () => assert.deepEqual(await append({ previousKey: callable({ publicKey: witness.publicKey, sign: signer(witness) }) }), { code: 'TLOG_COMMIT_SETTINGS', entries: 'NOT_COMMITTED' }));
test('append: a function as repeat', async () => assert.deepEqual(await append({ repeat: callable({ previous: null }) }), { code: 'TLOG_COMMIT_SETTINGS', entries: 'UNKNOWN' }));
test('append: a stored state whose files are no list', async () => assert.deepEqual(await append({}, { read: () => ({ size: 0n, root: empty, files: { map: () => [] } }) }), { code: 'TLOG_COMMIT_READ', entries: 'NOT_COMMITTED' }));
test('append: a clock that gives 5.5', async () => assert.deepEqual(await append({ clock: () => 5.5 }), { code: 'TLOG_COMMIT_CLOCK', entries: 'COMMITTED', size: 1n }));
test('append: a repeated call that stores the entries and cannot write a file has no previous state', async () => {
  const error = await append({ repeat: { previous: null } }, { writeFile: () => false });
  assert.deepEqual([error.code, error.entries, error.size, Object.hasOwn(error, 'previous')], ['TLOG_COMMIT_FILE', 'COMMITTED', 1n, false]);
});

const good = note(1, logLine, witnessLine);
test('check the state of a log: an object with a length as the notes', async () => {
  assert.equal((await checkLogState(null, [good], policy, { readFile })).result, 'BEHIND');
  await rejectsCode(checkLogState(null, listLike(good), policy, { readFile }), 'TLOG_RESTORE_SETTINGS');
});
test('check the state of a witness: an object with a length as the notes, and no log keys', async () => {
  const check = (notes, extra) => checkWitnessState(null, notes, { name, publicKey: witness.publicKey, logKeys, ...extra }, { readTile: readFile });
  assert.equal((await check([good])).result, 'BEHIND');
  await rejectsCode(check(listLike(good)), 'WITNESS_RESTORE_SETTINGS');
  await rejectsCode(check(['x'], { logKeys: undefined }), 'WITNESS_RESTORE_SETTINGS');
});
