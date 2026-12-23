// Freeze the verify-only ML-DSA-44 scope: log signatures under C2SP type 0x06 and
// external ML-DSA-44 witness cosignatures. The ML-DSA-44 signatures stand for an
// external log or witness; every signature this component emits is ML-DSA-87.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { postAddCheckpoint } from '../reference/add-checkpoint-client.mjs';
import { processAddCheckpoint, processAddCheckpointBytes, processMonitorCheckpoint } from '../reference/add-checkpoint.mjs';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { postSignSubtree } from '../reference/client.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { processSignSubtree, processSignSubtreeBytes } from '../reference/http.mjs';
import { getMonitorCheckpoint } from '../reference/monitor-client.mjs';
import { verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeResponse } from '../reference/transport.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const origin = 'log.example/mldsa44';
const witnessName = 'witness.example/mldsa44';
const leaf = Buffer.from('certconcord-mldsa44-verify-only-leaf-v1', 'ascii');
const root = createHash('sha256').update(Buffer.concat([Buffer.from([0]), leaf])).digest();
const size = 1n;
const logTime = 1700000000n;
const witnessTime = 1700000050n;
const at = 1700000100;

const log44 = generateKeyPairSync('ml-dsa-44');
const log87 = generateKeyPairSync('ml-dsa-87');
const witness44 = generateKeyPairSync('ml-dsa-44');
const witness87 = generateKeyPairSync('ml-dsa-87');
const spki = key => key.export({ format: 'der', type: 'spki' });
const stamp = value => { const b = Buffer.alloc(8); b.writeBigUInt64BE(value); return b; };
const mlSign = (privateKey, input) => sign(null, input, { key: privateKey, context: Buffer.alloc(0) });
const cosign = (privateKey, name, timestamp, start = 0n, end = size) =>
  mlSign(privateKey, subtreeInput({ name, origin, start, end, root, timestamp }));
const line = (name, payload) => `— ${name} ${payload.toString('base64')}\n`;
const flip = bytes => { const copy = Buffer.from(bytes); copy[copy.length - 1] ^= 1; return copy; };
const body = (extensions = []) => `${origin}\n${size}\n${root.toString('base64')}\n${extensions.map(item => item + '\n').join('')}`;
const plain = body();
const extended = body(['certconcord.example/extension value']);

const log44ID = mlDsa44C2spKeyID(origin, log44.publicKey);
const log87ID = mlDsa87C2spKeyID(origin, log87.publicKey);
const wrongType44ID = createHash('sha256').update(Buffer.concat([Buffer.from(origin + '\n'), Buffer.from([0x05]),
  log44.publicKey.export({ format: 'raw-public' })])).digest().subarray(0, 4);
const witness44ID = mlDsa44C2spKeyID(witnessName, witness44.publicKey);
const witness87Hint = mlDsa87KeyID(witnessName, witness87.publicKey);
const sig44Log = cosign(log44.privateKey, origin, logTime);
const sig87Log = cosign(log87.privateKey, origin, logTime);
const log44Line = ({ keyID = log44ID, timestamp = logTime, signature } = {}) =>
  line(origin, Buffer.concat([keyID, stamp(timestamp), signature ?? cosign(log44.privateKey, origin, timestamp)]));
const log87Line = line(origin, Buffer.concat([log87ID, stamp(logTime), sig87Log]));
const addRequest = (text, lines) => `old 0\n\n${text}\n${lines.join('')}`;

// Wires shared by cases. Each is stored once with its length and digest.
const wires = {};
const wire = (id, text) => { wires[id] = text; return id; };

wire('add-log44', addRequest(plain, [log44Line()]));
wire('add-log44-and-log87', addRequest(plain, [log44Line(), log87Line]));
wire('add-log44-extension', addRequest(extended, [log44Line()]));
wire('add-log44-timestamp-zero', addRequest(plain, [log44Line({ timestamp: 0n })]));
wire('add-log44-timestamp-future', addRequest(plain, [log44Line({ timestamp: BigInt(at) + 31n })]));
wire('add-log44-timestamp-at-skew-limit', addRequest(plain, [log44Line({ timestamp: BigInt(at) + 30n })]));
wire('add-log44-bad-signature', addRequest(plain, [log44Line({ signature: flip(sig44Log) })]));
wire('add-log44-one-byte-short', addRequest(plain, [log44Line({ signature: sig44Log.subarray(0, 2419) })]));
wire('add-log87-signature-under-log44-key-id', addRequest(plain, [line(origin, Buffer.concat([log44ID, stamp(logTime), sig87Log]))]));
wire('add-log44-under-wrong-type-key-id', addRequest(plain, [log44Line({ keyID: wrongType44ID, signature: sig44Log })]));

// Subtree requests: one checkpoint cosigned by the external ML-DSA-44 witness.
const subtreeCheckpoint = (lineText, text = plain) => `${text}\n${lineText}`;
const witness44CheckpointLine = ({ signature, timestamp = witnessTime } = {}) =>
  line(witnessName, Buffer.concat([witness44ID, stamp(timestamp), signature ?? cosign(witness44.privateKey, witnessName, timestamp)]));
const subtreeRequest = checkpoint => `subtree 0 1\n${root.toString('base64')}\n\n${checkpoint}`;
const sigWitness44 = cosign(witness44.privateKey, witnessName, witnessTime);
const sigWitness87 = cosign(witness87.privateKey, witnessName, witnessTime);
wire('subtree-witness44', subtreeRequest(subtreeCheckpoint(witness44CheckpointLine())));
wire('subtree-witness44-bad-signature', subtreeRequest(subtreeCheckpoint(witness44CheckpointLine({ signature: flip(sigWitness44) }))));
wire('subtree-witness87-signature-under-witness44-key-id', subtreeRequest(subtreeCheckpoint(
  line(witnessName, Buffer.concat([witness44ID, stamp(witnessTime), sigWitness87])))));
wire('subtree-witness44-extension', subtreeRequest(subtreeCheckpoint(
  witness44CheckpointLine(), extended)));
wire('subtree-witness44-timestamp-zero', subtreeRequest(subtreeCheckpoint(witness44CheckpointLine({ timestamp: 0n }))));
const responseSig44 = cosign(witness44.privateKey, witnessName, 0n);
const responseSig87 = cosign(witness87.privateKey, witnessName, 0n);
wire('response-witness44', responseSig44.toString('base64') + '\n');
wire('response-witness44-bad', flip(responseSig44).toString('base64') + '\n');
wire('response-witness87-length', responseSig87.toString('base64') + '\n');

// External ML-DSA-44 witness responses to add-checkpoint.
const addResponse = (keyID, signature) => line(witnessName, Buffer.concat([keyID, stamp(witnessTime), signature]));
wire('add-response-witness44', addResponse(witness44ID, sigWitness44));
wire('add-response-witness44-bad', addResponse(witness44ID, flip(sigWitness44)));
wire('add-response-witness87-length', addResponse(witness44ID, sigWitness87));

// Monitor records served by an external ML-DSA-44 witness for the ML-DSA-44 log.
const monitorNote = witnessLine => `${plain}\n${log44Line()}${witnessLine}`;
wire('monitor-log44-witness44', monitorNote(addResponse(witness44ID, sigWitness44)));
wire('monitor-log44-witness44-bad', monitorNote(addResponse(witness44ID, flip(sigWitness44))));
wire('monitor-log44-witness87-length', monitorNote(addResponse(witness44ID, sigWitness87)));

const keys = {
  log44: log44.publicKey, log87: log87.publicKey, witness44: witness44.publicKey, witness87: witness87.publicKey,
};

async function serve(status, bodyText, run) {
  let requests = 0;
  const server = createServer((request, response) => {
    requests++;
    request.resume();
    response.writeHead(status);
    response.end(bodyText);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const value = await run(`http://127.0.0.1:${server.address().port}/witness`);
    return { value, requests };
  } catch (error) { return { error, requests }; }
  finally { await new Promise(resolve => server.close(resolve)); }
}
const code = fn => { try { fn(); return 'VALID'; } catch (error) { return error.code ?? String(error); } };

// Every component-emitted signature is ML-DSA-87 from witness87.
const emit = { calls: 0 };
const emitSign = input => { emit.calls++; return mlSign(witness87.privateKey, input); };

async function run(item) {
  emit.calls = 0;
  const text = wires[item.wire];
  const witness = { name: witnessName, publicKey: keys[item.witnessKey], at };
  if (item.entry === 'processAddCheckpoint' || item.entry === 'processAddCheckpointBytes') {
    const settings = { name: witnessName, publicKey: keys[item.witnessKey], at,
      logKeys: value => value === origin ? item.logKeys.map(label => ({ name: origin, publicKey: keys[label] })) : null,
      latest: () => ({ size: 0n, timestamp: 0n }), sign: emitSign };
    let result;
    try {
      result = item.entry === 'processAddCheckpoint' ? processAddCheckpoint(text, settings)
        : processAddCheckpointBytes(Buffer.from(text, 'utf8'), settings);
    } catch (error) { return { expected: error.code, signerCalls: emit.calls, requests: 0 }; }
    return { expected: `HTTP_${result.status}`, signerCalls: emit.calls, requests: 0, result };
  }
  if (item.entry === 'processSignSubtree' || item.entry === 'processSignSubtreeBytes') {
    const settings = { ...witness, originKnown: value => value === origin, sign: emitSign };
    let result;
    try {
      result = item.entry === 'processSignSubtree' ? processSignSubtree(text, settings)
        : processSignSubtreeBytes(Buffer.from(text, 'utf8'), settings);
    } catch (error) { return { expected: error.code, signerCalls: emit.calls, requests: 0 }; }
    return { expected: `HTTP_${result.status}`, signerCalls: emit.calls, requests: 0 };
  }
  if (item.entry === 'verifySubtreeCheckpoint')
    return { expected: code(() => verifySubtreeCheckpoint(text.slice(text.indexOf('\n\n') + 2), witness)), signerCalls: 0, requests: 0 };
  if (item.entry === 'verifySubtreeRequest')
    return { expected: code(() => verifySubtreeRequest(text, witness)), signerCalls: 0, requests: 0 };
  if (item.entry === 'verifySubtreeResponse')
    return { expected: code(() => verifySubtreeResponse(text, wires[item.response], witness)), signerCalls: 0, requests: 0 };
  if (item.entry === 'postSignSubtree') {
    const { error, requests } = await serve(200, wires[item.response], prefix => postSignSubtree(prefix, text, witness));
    return { expected: error ? error.code : 'VALID', signerCalls: 0, requests };
  }
  if (item.entry === 'postAddCheckpoint') {
    const { error, requests } = await serve(200, wires[item.response], prefix => postAddCheckpoint(prefix, text, witness));
    return { expected: error ? error.code : 'VALID', signerCalls: 0, requests };
  }
  if (item.entry === 'getMonitorCheckpoint') {
    const logKeys = item.logKeys.map(label => ({ name: label.startsWith('witness') ? witnessName : origin, publicKey: keys[label] }));
    const served = processMonitorCheckpoint(createHash('sha256').update(origin).digest('hex') + '/checkpoint', () => text);
    const { error, requests } = await serve(served.status, served.body, prefix => getMonitorCheckpoint(prefix, origin, witness, logKeys));
    return { expected: error ? error.code : 'VALID', signerCalls: 0, requests };
  }
  throw new Error(item.entry);
}

const definitions = [];
const add = (id, entry, wireId, expected, extra = {}) => definitions.push({ id, entry, wire: wireId, expected, ...extra });
for (const entry of ['processAddCheckpoint', 'processAddCheckpointBytes']) {
  const short = entry === 'processAddCheckpoint' ? 'text' : 'bytes';
  const log = (id, wireId, expected, logKeys = ['log44']) =>
    add(`log44-${short}-${id}`, entry, wireId, expected, { logKeys, witnessKey: 'witness87' });
  log('accepted', 'add-log44', 'HTTP_200');
  log('beside-log87', 'add-log44-and-log87', 'HTTP_200', ['log44', 'log87']);
  log('extension-line-not-counted', 'add-log44-extension', 'HTTP_403');
  log('timestamp-zero', 'add-log44-timestamp-zero', 'HTTP_403');
  log('timestamp-future', 'add-log44-timestamp-future', 'HTTP_403');
  log('timestamp-at-skew-limit', 'add-log44-timestamp-at-skew-limit', 'HTTP_200');
  log('bad-signature', 'add-log44-bad-signature', 'HTTP_403');
  log('one-byte-short', 'add-log44-one-byte-short', 'HTTP_403');
  log('mldsa87-signature-under-0x06-key-id', 'add-log87-signature-under-log44-key-id', 'HTTP_403');
  log('key-id-under-other-type', 'add-log44-under-wrong-type-key-id', 'HTTP_403');
  log('mldsa87-key-for-mldsa44-line', 'add-log44', 'HTTP_403', ['log87']);
  add(`service-${short}-refuses-mldsa44-witness-key`, entry, 'add-log44', 'NOTE_KEY_SCHEME', { logKeys: ['log44'], witnessKey: 'witness44' });
}
for (const entry of ['processSignSubtree', 'processSignSubtreeBytes'])
  add(`service-${entry === 'processSignSubtree' ? 'text' : 'bytes'}-refuses-mldsa44-subtree-witness`, entry, 'subtree-witness44', 'NOTE_KEY_SCHEME', { witnessKey: 'witness44' });
for (const entry of ['verifySubtreeCheckpoint', 'verifySubtreeRequest', 'verifySubtreeResponse', 'postSignSubtree']) {
  const sub = (id, wireId, expected, extra = {}) =>
    add(`witness44-${entry}-${id}`, entry, wireId, expected, { witnessKey: 'witness44', response: 'response-witness44', ...extra });
  sub('accepted', 'subtree-witness44', 'VALID');
  sub('bad-checkpoint-signature', 'subtree-witness44-bad-signature', 'CHECKPOINT_SIGNATURE');
  sub('mldsa87-signature-under-0x06-key-id', 'subtree-witness87-signature-under-witness44-key-id', 'CHECKPOINT_SIGNATURE');
  sub('extension-line', 'subtree-witness44-extension', 'SUBTREE_CHECKPOINT_EXTENSIONS');
  sub('timestamp-zero', 'subtree-witness44-timestamp-zero', 'CHECKPOINT_TIMESTAMP_ZERO');
  sub('mldsa87-key-for-mldsa44-line', 'subtree-witness44', 'SUBTREE_WITNESS_KEY', { witnessKey: 'witness87' });
  if (entry === 'verifySubtreeResponse' || entry === 'postSignSubtree') {
    sub('bad-response', 'subtree-witness44', 'SUBTREE_SIGNATURE', { response: 'response-witness44-bad' });
    sub('mldsa87-length-response', 'subtree-witness44', 'SUBTREE_SIGNATURE_LENGTH', { response: 'response-witness87-length' });
  }
}
const addClient = (id, response, expected, witnessKey = 'witness44') =>
  add(`witness44-postAddCheckpoint-${id}`, 'postAddCheckpoint', 'add-log44', expected, { witnessKey, response });
addClient('accepted', 'add-response-witness44', 'VALID');
addClient('bad-signature', 'add-response-witness44-bad', 'ADD_CHECKPOINT_SIGNATURE');
addClient('mldsa87-length-under-0x06-key-id', 'add-response-witness87-length', 'ADD_CHECKPOINT_SIGNATURE');
addClient('mldsa87-key-for-mldsa44-line', 'add-response-witness44', 'ADD_CHECKPOINT_RESPONSE', 'witness87');
const monitor = (id, wireId, expected, logKeys = ['log44'], witnessKey = 'witness44') =>
  add(`monitor-${id}`, 'getMonitorCheckpoint', wireId, expected, { logKeys, witnessKey });
monitor('log44-witness44-accepted', 'monitor-log44-witness44', 'VALID');
monitor('log44-witness44-bad-witness-signature', 'monitor-log44-witness44-bad', 'MONITOR_WITNESS_SIGNATURE');
monitor('log44-witness44-mldsa87-length', 'monitor-log44-witness87-length', 'MONITOR_WITNESS_SIGNATURE');
monitor('witness44-key-also-log-key', 'monitor-log44-witness44', 'MONITOR_POLICY', ['log44', 'witness44']);
monitor('mldsa87-log-key-for-mldsa44-line', 'monitor-log44-witness44', 'MONITOR_LOG_SIGNATURE', ['log87']);

const cases = [];
for (const item of definitions) {
  const outcome = await run(item);
  assert.equal(outcome.expected, item.expected, item.id);
  const signs = item.expected === 'HTTP_200' ? 1 : 0;
  assert.equal(outcome.signerCalls, signs, item.id);
  const posts = ['VALID', 'SUBTREE_SIGNATURE', 'SUBTREE_SIGNATURE_LENGTH', 'ADD_CHECKPOINT_SIGNATURE', 'ADD_CHECKPOINT_RESPONSE',
    'MONITOR_WITNESS_SIGNATURE', 'MONITOR_LOG_SIGNATURE'].includes(item.expected)
    && ['postSignSubtree', 'postAddCheckpoint', 'getMonitorCheckpoint'].includes(item.entry) ? 1 : 0;
  assert.equal(outcome.requests, posts, item.id);
  const entry = { ...item, signerCalls: outcome.signerCalls, requests: outcome.requests };
  if (outcome.result?.status === 200) {
    entry.responseUtf8Hex = Buffer.from(outcome.result.body, 'utf8').toString('hex');
    entry.monitorNoteUtf8Hex = Buffer.from(outcome.result.record.monitorNote, 'utf8').toString('hex');
  }
  cases.push(entry);
}

const vector = {
  schemaVersion: 1,
  scope: 'ML-DSA-44 is verified only; component-emitted signatures are ML-DSA-87',
  source: { checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature', signedNote: 'c2spNote', mtcTlog: 'c2spMtcTlog' },
  origin, witnessName, leafAscii: leaf.toString('ascii'), rootHex: root.toString('hex'), size: Number(size),
  logTimestamp: Number(logTime), witnessTimestamp: Number(witnessTime), at, maxFutureSkew: 30,
  keys: {
    log44: { spkiHex: spki(log44.publicKey).toString('hex'), keyIDHex: log44ID.toString('hex'), otherTypeKeyIDHex: wrongType44ID.toString('hex') },
    log87: { spkiHex: spki(log87.publicKey).toString('hex'), keyIDHex: log87ID.toString('hex') },
    witness44: { spkiHex: spki(witness44.publicKey).toString('hex'), keyIDHex: witness44ID.toString('hex') },
    witness87: { spkiHex: spki(witness87.publicKey).toString('hex'), keyHintHex: witness87Hint.toString('hex') },
  },
  wires: Object.fromEntries(Object.entries(wires).map(([id, text]) => {
    const bytes = Buffer.from(text, 'utf8');
    return [id, { utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) }];
  })),
  cases,
};
writeFileSync(new URL('../vectors/mldsa44-verify-only.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('mldsa44 verify-only vectors', cases.length, cases.map(item => `${item.id}:${item.expected}`).join(' '));
