// Runs the cases of vectors/number-limits.json. A case has one call and its input.
// Used by the vector builder and the Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { logSignatureStatus, parseAddCheckpointRequest, processAddCheckpoint, processAddCheckpointBytes, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { postSignSubtree } from './client.mjs';
import { verifyConsistency } from './consistency.mjs';
import { processSignSubtreeBytes } from './http.mjs';
import { checkWitnessLine, getMonitorCheckpoint } from './monitor-client.mjs';
import { c2spNameBytes } from './name.mjs';
import { formatTlogProof } from './tlog-proof.mjs';
import { parseTlogPolicy, parseVerifierKey, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { encodeSubtreeRequest, parseCheckpointEnvelope, parseSubtreeRequest, parseSubtreeResponse, validSubtreeProof, verifySubtreeCheckpoint } from './transport.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest();
const read = path => readFileSync(new URL('../' + path, import.meta.url));
const publicKeyOf = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
const keyOf = (vector, id) => ({ name: vector.keys[id].name, publicKey: publicKeyOf(vector.keys[id].spkiHex) });
const root = value => Buffer.alloc(value.bytes, value.fill, 'hex');
const limitsOf = ({ maxFutureSkew }) => maxFutureSkew === undefined ? {} : { maxFutureSkew };

// A text is a list of parts: characters, repeated characters, a stored line, or the base64
// of some bytes that are followed by one byte value many times.
export const textOf = (vector, parts) => parts.map(part => typeof part === 'string' ? part
  : part.repeat !== undefined ? part.repeat.repeat(part.times)
    : part.line !== undefined ? vector.lines[part.line].text
      : part.key !== undefined ? vector.verifierKeys[part.key]
        : Buffer.concat([Buffer.from(part.base64, 'hex'), Buffer.alloc(part.times ?? 0, part.fill ?? '00', 'hex')]).toString('base64')).join('');

async function coded(run) {
  try { return await run(); } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { expected: error.code };
  }
}
// `requests` counts the requests that the client sent.
async function withServer(vector, { reply, status = 200, contentType }, run) {
  let requests = 0;
  const server = createServer((request, response) => {
    requests++;
    request.resume().on('end', () => response.writeHead(status, contentType ? { 'content-type': contentType } : {}).end(textOf(vector, reply)));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { return { ...await coded(() => run(`http://127.0.0.1:${server.address().port}/`)), requests }; } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

const boolean = value => ({ expected: value ? 'TRUE' : 'FALSE' });
const answer = ({ status, body, record }, calls) => ({ expected: `HTTP_${status}`, bodyBytes: body.length, ...(calls && { signerCalls: calls() }), ...(record && { noteBytes: Buffer.byteLength(record.monitorNote) }) });

// The stored signature of a key over the exact bytes that the function asks for.
export const storedSignature = vector => (key, input) => {
  const found = vector.signatures.find(item => item.key === key && item.inputSha256 === sha256(input).toString('hex'));
  if (!found) throw new Error('no signature is stored for ' + key);
  return Buffer.from(found.base64, 'base64');
};
function addService(vector, item, signature) {
  let calls = 0;
  const state = { size: 0n, timestamp: 0n };
  if (item.state) Object.assign(state, { size: BigInt(item.state.size), timestamp: BigInt(item.state.timestamp), root: item.state.rootHex && Buffer.from(item.state.rootHex, 'hex') });
  return { calls: () => calls, options: { ...keyOf(vector, 'witness'), at: item.at ?? vector.at, logKeys: () => [keyOf(vector, 'log')], latest: () => state,
    sign: input => { calls++; return signature('witness', input); }, ...(item.previousKey === 'empty object' && { previousKey: {} }) } };
}

const runners = {
  c2spNameBytes(vector, item) {
    const bytes = c2spNameBytes(item.codePoint === undefined ? textOf(vector, item.text) : 'a'.repeat(item.before) + String.fromCodePoint(item.codePoint) + 'b'.repeat(item.after));
    return bytes === null ? { expected: 'NULL' } : { expected: 'VALID', bytes: bytes.length };
  },
  parseCheckpointEnvelope(vector, item) {
    const { size, signatures } = parseCheckpointEnvelope(textOf(vector, item.text));
    return { expected: 'VALID', size: size.toString(), signatures: signatures.length };
  },
  encodeSubtreeRequest: (vector, item) => ({ expected: 'VALID', bytes: Buffer.byteLength(encodeSubtreeRequest({ start: 0, end: 1, root: Buffer.from(vector.rootHex, 'hex'), proof: [], checkpoint: textOf(vector, item.text) })) }),
  parseSubtreeRequest: (vector, item) => ({ expected: 'VALID', hashes: parseSubtreeRequest(textOf(vector, item.text)).proof.length }),
  parseSubtreeResponse: (vector, item) => ({ expected: 'VALID', bytes: parseSubtreeResponse(textOf(vector, item.text)).length }),
  verifySubtreeCheckpoint(vector, item) {
    const { size } = verifySubtreeCheckpoint(textOf(vector, item.text), { ...keyOf(vector, item.key), at: item.at ?? vector.at, ...limitsOf(item) });
    return { expected: 'VALID', size: size.toString() };
  },
  validSubtreeProof: (vector, { start, end, size, node, tree }) => boolean(validSubtreeProof({ start: BigInt(start), end: BigInt(end), root: root(node), proof: [] }, { size: BigInt(size), root: root(tree) })),
  subtreeInput: (vector, { start, end, timestamp }) => ({ expected: 'VALID', bytes: subtreeInput({ name: vector.keys.witness.name, origin: vector.keys.log.name, start: BigInt(start), end: BigInt(end),
    root: Buffer.from(vector.rootHex, 'hex'), timestamp: BigInt(timestamp) }).length }),
  // The signature is a view of a longer buffer, so a view that is one byte short has the last byte behind it.
  verifyCosignature(vector, item, signature) {
    const context = { name: vector.keys.witness.name, origin: vector.keys.log.name, start: 0n, end: 1n, root: Buffer.from(vector.rootHex, 'hex'), timestamp: BigInt(item.timestamp) };
    const bytes = Buffer.concat([signature('witness', subtreeInput(context)), Buffer.alloc(1)]);
    return boolean(verifyCosignature(context, bytes.subarray(0, item.signatureBytes), keyOf(vector, 'witness').publicKey));
  },
  processSignSubtreeBytes(vector, item) {
    let calls = 0;
    const result = processSignSubtreeBytes(Buffer.from(textOf(vector, item.text)), { ...keyOf(vector, 'witness'), at: vector.at, originKnown: () => true, sign: () => { calls++; throw new Error('sign'); } });
    return answer(result, () => calls);
  },
  postSignSubtree: (vector, item) => withServer(vector, item, async url => ({ expected: 'VALID', bytes: (await postSignSubtree(url, textOf(vector, item.text), { ...keyOf(vector, 'witness'), at: vector.at })).length })),
  parseAddCheckpointRequest(vector, item) {
    const { oldSize, proof } = parseAddCheckpointRequest(textOf(vector, item.text));
    return { expected: 'VALID', oldSize: oldSize.toString(), hashes: proof.length };
  },
  processAddCheckpoint(vector, item, signature) {
    const { options, calls } = addService(vector, item, signature);
    return answer(processAddCheckpoint(textOf(vector, item.text), options), calls);
  },
  processAddCheckpointBytes(vector, item, signature) {
    const { options, calls } = addService(vector, item, signature);
    return answer(processAddCheckpointBytes(Buffer.from(textOf(vector, item.text)), options), calls);
  },
  // The Ed25519 signatures of the merged vectors cover the checkpoint text only, so the first
  // log name can fill the note up to its limit.
  processAddCheckpointWithPreviousKey(vector, item, signature) {
    const [capacity, logs] = vector.sources.map(({ path, sha256: hash }) => {
      const bytes = read(path);
      if (sha256(bytes).toString('hex') !== hash) throw new Error(path);
      return JSON.parse(bytes);
    });
    const names = Array.from({ length: item.logLines }, (_, index) => capacity.origin + (index ? '' : 'x'.repeat(item.firstNameFill)));
    const lines = names.map((name, index) => {
      const raw = Buffer.from(logs.logSpkiHex[index], 'hex').subarray(-32), id = sha256(Buffer.concat([Buffer.from(`${name}\n\u0001`), raw])).subarray(0, 4);
      return `\u2014 ${name} ${Buffer.concat([id, Buffer.from(capacity.logSignatureHex[index], 'hex')]).toString('base64')}\n`;
    });
    let calls = 0;
    const signer = key => input => { calls++; return signature(key, input); };
    const name = 'w'.repeat(item.witnessNameBytes);
    const text = `${capacity.prefixAscii}${capacity.baseBodyAscii}${capacity.extensionAscii.repeat(capacity.extensionBytes)}\n\n${lines.join('')}`;
    return answer(processAddCheckpoint(text, { name, publicKey: keyOf(vector, 'witness').publicKey, at: capacity.at, sign: signer('witness'),
      logKeys: () => names.map((logName, index) => ({ name: logName, publicKey: publicKeyOf(logs.logSpkiHex[index]) })), latest: () => ({ size: 0n, timestamp: 0n }),
      previousKey: { publicKey: keyOf(vector, 'oldWitness').publicKey, sign: signer('oldWitness') } }), () => calls);
  },
  processMonitorCheckpoint: (vector, item) => answer(processMonitorCheckpoint('00'.repeat(32) + '/checkpoint', () => textOf(vector, item.text))),
  logSignatureStatus: (vector, item) => ({ expected: logSignatureStatus(parseCheckpointEnvelope(textOf(vector, item.text)), [keyOf(vector, 'log')], { at: item.at ?? vector.at, ...limitsOf(item) }).status.toUpperCase() }),
  postAddCheckpoint: (vector, item) => withServer(vector, item, async url => {
    const { status, timestamp, latestSize } = await postAddCheckpoint(url, textOf(vector, item.text), { ...keyOf(vector, 'witness'), at: item.at ?? vector.at, ...limitsOf(item) });
    return { expected: `HTTP_${status}`, ...(status === 200 ? { timestamp: timestamp.toString() } : { latestSize: latestSize.toString() }) };
  }),
  checkWitnessLine(vector, item) {
    const { signatures, ...checkpoint } = parseCheckpointEnvelope(textOf(vector, item.text)), { name, publicKey } = keyOf(vector, 'witness');
    return { expected: 'VALID', timestamp: checkWitnessLine({ ...checkpoint, signatures: Array(item.times).fill(signatures[0]) }, { name, keyID: mlDsa87KeyID(name, publicKey), publicKey }, { at: vector.at, maxFutureSkew: 30 }).toString() };
  },
  getMonitorCheckpoint: (vector, item) => withServer(vector, item, async url => ({ expected: 'VALID',
    timestamp: (await getMonitorCheckpoint(url, vector.keys.log.name, { ...keyOf(vector, 'witness'), at: item.at ?? vector.at, ...limitsOf(item) }, [keyOf(vector, 'log')])).timestamp.toString() })),
  formatTlogProof: (vector, item) => ({ expected: 'VALID', bytes: formatTlogProof({ index: 0n, proof: Array(item.nodes ?? 0).fill(item.node), checkpoint: textOf(vector, item.checkpoint),
    ...(item.extraBytes !== undefined && { unauthenticatedExtra: Buffer.alloc(item.extraBytes) }) }).length }),
  parseVerifierKey: (vector, item) => ({ expected: 'VALID', algorithm: parseVerifierKey(textOf(vector, item.text), item.role).algorithm }),
  parseTlogPolicy(vector, item) {
    const { logs, witnesses, groups, quorumNone } = parseTlogPolicy(Buffer.from(textOf(vector, item.text)));
    return { expected: 'VALID', logs: logs.length, witnesses: witnesses.length, groups: groups.length, quorumNone };
  },
  verifyCheckpointPolicy: (vector, item) => ({ expected: 'VALID', witnesses: verifyCheckpointPolicy(textOf(vector, item.text), parseTlogPolicy(Buffer.from(textOf(vector, item.policy))), { at: vector.at }).witnesses.length }),
  verifyConsistency: (vector, { oldSize, newSize, oldRoot, newRoot, nodes = [] }) => boolean(verifyConsistency(BigInt(oldSize), BigInt(newSize), root(oldRoot), root(newRoot), nodes.map(root))),
};
runners.verifyConsistencyOfEmptyTrees = (vector, { size }) => boolean(verifyConsistency(BigInt(size), BigInt(size), sha256(''), sha256(''), []));

export const runCase = (vector, item, signature = storedSignature(vector)) => coded(() => runners[item.call](vector, item, signature));
