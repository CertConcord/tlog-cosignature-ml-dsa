// Runs the cases of vectors/witness-key-overlap.json. Used by the vector builder and
// the Node test only.
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';

export const sha = value => createHash('sha256').update(value).digest('hex');
export const sourcePaths = ['vectors/key-rotation.json', 'vectors/tlog-policy.json', 'vectors/monitor-65-signatures.json',
  'vectors/combined-capacity.json', 'vectors/key-hint-collision.json'];
const [rotation, policy, many, large, collision] = sourcePaths.map(path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url))));
const publicKey = spkiHex => createPublicKey({ key: Buffer.from(spkiHex, 'hex'), format: 'der', type: 'spki' });

// Checkpoints with stored log signatures: `one` has an Ed25519 and an ML-DSA-87 log
// line, `next` and `other-next` are two trees of the key-rotation log, `many` has 64
// log lines, and `large` is the largest request of the combined-capacity vectors.
const base = ({ origin, size, rootHex }) => ({ origin, size, rootHex, body: `${origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n` });
const rotated = (checkpoint, lines) => ({ ...base(rotation.checkpoints[checkpoint]), lines: lines.map(id => rotation.lines[id].text) });
const manyNote = Buffer.from(many.request64Utf8Hex, 'hex').toString().slice('old 0\n\n'.length);
const largeBody = large.baseBodyAscii + large.extensionAscii.repeat(large.extensionBytes) + '\n';
export const checkpoints = {
  one: rotated('one', ['log-old', 'log-new']), next: rotated('next', ['log-next']), 'other-next': rotated('other-next', ['log-other-next']),
  many: { ...base(many), lines: manyNote.slice(manyNote.indexOf('\n\n') + 2).trimEnd().split('\n').map(line => line + '\n') },
  large: { ...base(large), body: largeBody, lines: large.logSignatureHex.map((hex, index) => {
    const id = Buffer.from(sha(Buffer.concat([Buffer.from(`${large.origin}\n\x01`), Buffer.from(many.logSpkiHex[index], 'hex').subarray(-32)])), 'hex').subarray(0, 4);
    return `\u2014 ${large.origin} ${Buffer.concat([id, Buffer.from(hex, 'hex')]).toString('base64')}\n`;
  }) },
};
const stored = {
  'old-44': rotation.keys['witness-old'].spkiHex, 'log-ed': rotation.keys['log-old'].spkiHex, 'log-87': rotation.keys['log-new'].spkiHex,
  'log-44': '30820532300b06096086480165030403110382052100' + Buffer.from(policy.vkeys['log-44'].split('+').slice(2).join('+'), 'base64').subarray(1).toString('hex'),
  'rotation-log': rotation.keys['rotation-log'].spkiHex, 'collision-first': collision.firstSpkiHex, 'collision-second': collision.secondSpkiHex,
};
export const old44Line = rotation.lines['witness-old'].text;
const keyOf = (vector, id) => publicKey(vector.keys[id] ?? stored[id]);
function admittedLogs(vector, { checkpoint, logs }) {
  const name = checkpoints[checkpoint].origin;
  // A number admits that many of the 64 stored log keys.
  if (typeof logs === 'number') return many.logSpkiHex.slice(0, logs).map(hex => ({ name, publicKey: publicKey(hex) }));
  return logs.map(id => ({ name, publicKey: keyOf(vector, id) }));
}
const signatureBytes = (vector, id) => id === 'old-44' ? Buffer.from(old44Line.trimEnd().split(' ')[2], 'base64').subarray(12)
  : Buffer.from(vector.signatures[id].base64, 'base64');

export function requestText({ checkpoint, old = 0, proof = [], lines = true, malformed = false }) {
  const { body, lines: logLines } = checkpoints[checkpoint];
  const hashes = proof.map(hash => Buffer.from(hash, 'hex').toString('base64') + '\n').join('');
  return `${malformed ? 'new' : 'old'} ${old}\n${hashes}\n${body}\n${lines ? logLines.join('') : ''}`;
}

export function settingsOf(vector, item, calls) {
  const signer = (index, id) => () => { calls[index]++; return signatureBytes(vector, id); };
  const settings = { name: item.name, publicKey: keyOf(vector, item.key), at: vector.at,
    logKeys: () => item.unknownOrigin ? null : admittedLogs(vector, item),
    latest: () => item.state ? { size: BigInt(item.state.size), root: Buffer.from(item.state.rootHex, 'hex'), timestamp: BigInt(item.state.timestamp) } : { size: 0n, timestamp: 0n },
    sign: signer(0, item.sign) };
  if (item.previous === null) settings.previousKey = null;
  else if (item.previous !== undefined) {
    settings.previousKey = { publicKey: keyOf(vector, item.previous) };
    if (item.previousSign !== null) settings.previousKey.sign = signer(1, item.previousSign);
  }
  return settings;
}

async function served(reply, run) {
  const server = createServer((request, response) => { request.resume(); request.on('end', () => response.end(reply)); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { await run(`http://127.0.0.1:${server.address().port}/`); return 'VALID'; } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return error.code;
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

function outcomeOf(vector, item, entry, request) {
  const signerCalls = [0, 0];
  let value;
  try { value = entry(request, settingsOf(vector, item, signerCalls)); } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { result: { expected: error.code, signerCalls } };
  }
  const result = { expected: `HTTP_${value.status}`, signerCalls };
  if (value.status === 409) result.body = value.body;
  if (value.status !== 200) return { result };
  const { record } = value;
  return { value, result: { ...result, responseSha256: sha(value.body), responseLines: value.body.trimEnd().split('\n').length,
    monitorSha256: sha(record.monitorNote), monitorBytes: Buffer.byteLength(record.monitorNote),
    record: { previousSize: Number(record.previousSize), size: Number(record.size), rootHex: record.root.toString('hex'), timestamp: Number(record.timestamp) } } };
}

export async function runCase(vector, item) {
  const request = requestText(item), requestSha256 = sha(request);
  const { value, result } = outcomeOf(vector, item, processAddCheckpoint, request);
  // The byte entry gives the same result as the text entry.
  assert.deepEqual(outcomeOf(vector, item, processAddCheckpointBytes, Buffer.from(request)).result, result, item.id);
  if (!value) return { requestSha256, ...result };
  const readers = {};
  for (const id of [item.key, item.previous ?? item.absent]) {
    const witness = { name: item.name, publicKey: keyOf(vector, id), at: vector.at };
    readers[id] = { client: await served(value.body, url => postAddCheckpoint(url, request, witness)),
      monitor: await served(value.record.monitorNote, url => getMonitorCheckpoint(url, checkpoints[item.checkpoint].origin, witness, admittedLogs(vector, item))) };
  }
  return { requestSha256, ...result, readers };
}
