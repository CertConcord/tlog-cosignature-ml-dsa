// Runs the cases of vectors/names-and-comparisons.json. A case has one call and its input.
// fork-proof-limit-fixtures.mjs uses these calls too.
// Used by the vector builder and the Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { logSignatureStatus, parseAddCheckpointRequest, processAddCheckpoint, processAddCheckpointBytes } from './add-checkpoint.mjs';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { mlDsa87KeyID, selectMlDsa87Key } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { collectSubtreeSignatures, verifySubtreeSignatures } from './subtree-collect.mjs';
import { quorumIntersection } from './quorum-intersection.mjs';
import { createTileReader } from './tile-client.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy, parseVerifierKey, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { parseTlogProof } from './tlog-proof.mjs';
import { publishForCase } from './superseded-fixtures.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { appendEntries, entriesFromTiles, formatTilePath } from './tlog-tiles.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { witnessFaults } from './witness-faults.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = text => Buffer.from(text, 'hex');
const sourcePath = 'vectors/tlog-policy.json';
const sourceBytes = readFileSync(new URL('../' + sourcePath, import.meta.url));
// The lines of Ed25519 and ML-DSA-44 keys come from these merged vectors.
export const source = JSON.parse(sourceBytes);
export const sourceVectors = { [sourcePath]: sha256(sourceBytes) };

const publicKeyOf = ({ spkiHex }) => createPublicKey({ key: hex(spkiHex), format: 'der', type: 'spki' });
export function keyOf(vector, id) {
  if (vector.keys[id]) return { name: vector.keys[id].name, publicKey: publicKeyOf(vector.keys[id]) };
  const { name, publicKey } = parseVerifierKey(source.vkeys[id], id.startsWith('log') ? 'log' : 'witness');
  return { name, publicKey };
}
const textOfLine = (vector, id) => vector.lines[id] ?? source.lines[id];

// A line is the ID of a stored line, or that line with changes: `name` is another name,
// `broken` changes the last bit of the signature, `octets` keeps that many octets of the
// signature with its time, and `tail` is another last base64 digit. `idByte` changes the last
// bit of that byte of the key ID, counted from 0. Without it the key ID stays.
// A line with `filler` has that name and `octets` octets without a meaning.
export function lineOf(vector, value) {
  const { line, name, broken, octets, tail, filler, idByte } = typeof value === 'string' ? { line: value } : value;
  if (filler) return `\u2014 ${filler} ${Buffer.alloc(octets, 1).toString('base64')}\n`;
  const [dash, given, payload] = textOfLine(vector, line).trimEnd().split(' ');
  const bytes = Buffer.from(payload, 'base64');
  if (broken) bytes[bytes.length - 1] ^= 1;
  if (idByte !== undefined) bytes[idByte] ^= 1;
  const text = bytes.subarray(0, octets === undefined ? bytes.length : 4 + octets).toString('base64');
  return `${dash} ${name ?? given} ${tail ? text.replace(/[^=](?==*$)/, tail) : text}\n`;
}
// `rootText` replaces the base64 text of the root.
export function bodyOf(vector, { checkpoint, rootText, extension = '' }) {
  const { origin, size, rootHex } = vector.checkpoints[checkpoint];
  return `${origin}\n${size}\n${rootText ?? hex(rootHex).toString('base64')}\n${extension}`;
}
export const noteOf = (vector, item) => `${bodyOf(vector, item)}\n${item.lines.map(line => lineOf(vector, line)).join('')}`;
const requestOf = (vector, item) => `old 0\n\n${noteOf(vector, item)}`;

// Names the lines of a note. A line that is not stored under this text is reported by its name.
export function linesOf(vector, note) {
  const known = new Map(Object.keys({ ...source.lines, ...vector.lines }).map(id => [textOfLine(vector, id), id]));
  return note.slice(note.indexOf('\n\n') + 2).split(/(?<=\n)/).map(text => known.get(text) ?? `other ${text.split(' ')[1]}`);
}

// The stored signature over the exact bytes that the function asks for. For other bytes the
// signer returns octets that do not verify, so the call ends with an error of its own.
export const storedSignature = vector => (key, input) => {
  const found = vector.signatures.find(item => item.key === key && item.inputSha256 === sha256(input));
  return found ? Buffer.from(found.base64, 'base64') : Buffer.alloc(4627);
};

export async function coded(run, details = () => ({})) {
  try { return { ...await run(), ...details() }; } catch (error) {
    return { expected: error.code ?? error.name, ...details() };
  }
}
// `replies` has one answer for each request in turn, and the last one is given again. An
// answer with `cut` ends before its last octet.
export async function withServer(replies, run) {
  const bodies = [];
  const server = createServer(async (request, response) => {
    const parts = [];
    for await (const part of request) parts.push(part);
    bodies.push(Buffer.concat(parts).toString());
    const { status = 200, body, cut } = replies[Math.min(bodies.length, replies.length) - 1];
    if (!cut) { response.writeHead(status).end(body); return; }
    response.writeHead(status, { 'content-length': body.length + 1 });
    response.write(body, () => request.socket.destroy());
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { return await run(`http://127.0.0.1:${server.address().port}`, bodies); } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}
export const replyOf = (vector, item) => [{ body: (item.reply ?? []).map(line => lineOf(vector, line)).join('') }];
export const policyOf = (vector, lines, address = '', counting) => parseTlogPolicy(Buffer.from(lines.map(line =>
  line.replace('<url>', address).replace(/<([a-z0-9-]+)>/g, (_, id) => vector.verifierKeys[id] ?? source.vkeys[id]) + '\n').join('')), counting);
export const noTile = () => { throw new Error('no tile is needed'); };

// Values that JSON does not have.
const valueOf = value => value === null || typeof value !== 'object' ? value : 'bigint' in value ? BigInt(value.bigint) : Number(value.number);
const at = (vector, item) => item.at === undefined ? vector.at : valueOf(item.at);

// A stored record. `rootBytes` is another length of its root, and `form` puts its fields in a
// function or behind a proxy. `originForm` puts the origin in a `String` object or an array.
function recordOf(vector, value) {
  if (value === null) return null;
  const { origin, size, rootHex } = vector.checkpoints[value.checkpoint], { timestamp, rootBytes = 32, form, originForm } = value;
  const root = Buffer.concat([hex(rootHex), Buffer.alloc(1)]).subarray(0, rootBytes);
  const text = value.origin ?? origin, wrapped = { object: new String(text), array: [text] };
  const record = { origin: originForm ? wrapped[originForm] : text, size: BigInt(value.size ?? size), root, timestamp: typeof timestamp === 'object' ? valueOf(timestamp) : BigInt(timestamp) };
  return form === 'proxy' ? new Proxy(record, {}) : form === 'function' ? Object.assign(() => {}, record) : record;
}
// What a signer returns in place of the signature: one octet more, or a view that is one
// octet short and has the last octet behind it.
const changedSignature = { long: bytes => Buffer.concat([bytes, Buffer.alloc(1)]), short: bytes => bytes.subarray(0, -1) };

const adders = {
  processAddCheckpoint: (text, options) => processAddCheckpoint(text, options),
  processAddCheckpointBytes: (text, options) => processAddCheckpointBytes(Buffer.from(text), options),
  commitAddCheckpoint: (text, { at: now, latest, ...options }, store) => commitAddCheckpoint(Buffer.from(text), { ...options, clock: () => now }, store),
  commitThenSign: (text, { at: now, latest, ...options }, store) => commitThenSign(Buffer.from(text), { ...options, clock: () => now }, store),
};
// `reads` lists what each read of the store gives. `notFunctions` names settings that have a
// text as their value.
async function add(vector, item, signature) {
  let signerCalls = 0, reads = 0, note = null;
  const store = {
    read: () => recordOf(vector, (item.reads ?? [])[reads++] ?? null),
    replace: (origin, previous, record) => { note = record.monitorNote ?? null; return true; },
    publish: (origin, record, text) => { note = text; return true; },
  };
  const options = { ...keyOf(vector, 'witness'), at: at(vector, item), latest: () => ({ size: 0n, timestamp: 0n }),
    logKeys() {
      if (item.logKeysError) throw new TypeError(item.logKeysError);
      return [keyOf(vector, item.logKey)];
    },
    sign(input) {
      signerCalls++;
      const bytes = signature('witness', input);
      return item.signer ? changedSignature[item.signer](bytes) : bytes;
    },
    ...(item.attempts && { attempts: item.attempts }), ...Object.fromEntries((item.notFunctions ?? []).map(name => [name, 'text'])) };
  return coded(async () => {
    const { status, body, record } = await adders[item.call](requestOf(vector, item), options, store);
    note = record?.monitorNote ?? note;
    return { expected: `HTTP_${status}`, ...(status === 409 && { latestSize: body.trim() }), ...(note !== null && { noteLines: linesOf(vector, note) }) };
  }, () => ({ signerCalls, ...(item.countReads && { storeReads: reads }) }));
}

const evidenceOf = (vector, { stored, received, proof }) => ({ storedNote: noteOf(vector, stored), receivedNote: noteOf(vector, received), computedRoot: null, proof: proof.map(hex) });
export function treeOf(entries) {
  const { root, files } = appendEntries({ size: 0n, root: createHash('sha256').digest() }, entries, new Map());
  return { root, files: new Map(files.map(({ path, bytes }) => [path, bytes])) };
}
// The files of the tree of a checkpoint that lists its entries.
function filesByRoot(vector, root) {
  const { entries = [] } = Object.values(vector.checkpoints).find(item => item.entries && item.rootHex === root.toString('hex')) ?? {};
  return treeOf(entries.map(entry => Buffer.from(entry))).files;
}

const runners = {
  getMonitorCheckpoint: (vector, item) => withServer([{ body: noteOf(vector, item) }], url => coded(async () => {
    const { status } = await getMonitorCheckpoint(url, item.origin ?? vector.checkpoints[item.checkpoint].origin, { ...keyOf(vector, item.witness), at: at(vector, item) }, [keyOf(vector, item.logKey)]);
    return { expected: `HTTP_${status}` };
  })),
  verifyCheckpointPolicy: (vector, item) => coded(() => {
    const { logs, witnesses } = verifyCheckpointPolicy(noteOf(vector, item), policyOf(vector, item.policy), { at: at(vector, item) });
    return { expected: 'VALID', logs: logs.length, witnesses: witnesses.length };
  }),
  collectSubtreeSignatures: (vector, item) => withServer(replyOf(vector, item), url => coded(async () => {
    const { witnesses } = await collectSubtreeSignatures(noteOf(vector, item), policyOf(vector, item.policy, url), { start: 0n, end: BigInt(item.end), clock: () => at(vector, item),
      readTile: noTile, signal: new AbortController().signal });
    return { expected: 'DONE', witnesses: witnesses.map(({ result }) => result) };
  })),
  collectWitnessLines: (vector, item) => withServer(replyOf(vector, item), (url, bodies) => coded(async () => {
    const { quorumMet, note } = await collectWitnessLines(noteOf(vector, item), policyOf(vector, item.policy, url), { clock: () => at(vector, item), ...(item.keepLines && { keepLines: true }),
      readTile: noTile, signal: new AbortController().signal });
    return { expected: quorumMet ? 'QUORUM_MET' : 'QUORUM_NOT_MET', noteLines: linesOf(vector, note) };
  }, () => ({ requestLines: bodies.map(text => linesOf(vector, text.slice(text.indexOf('\n\n') + 2))) }))),
  compareWitnessViews: (vector, item) => withServer([{ body: noteOf(vector, item.view) }], url => coded(async () => {
    const { result, witnesses } = await compareWitnessViews(noteOf(vector, item), policyOf(vector, item.policy), { prefixes: new Map([[item.prefix, url]]), clock: () => at(vector, item),
      readTile: noTile, signal: new AbortController().signal });
    return { expected: result, witnesses: witnesses.map(witness => witness.result) };
  })),
  // Each view is on a server of its own.
  compareManyWitnessViews(vector, item) {
    const label = value => value === null ? 'stored' : value.toString();
    const open = ([name, ...others], urls) => name !== undefined ? withServer([{ body: noteOf(vector, item.views[name]) }], url => open(others, [...urls, [name, url]])) : coded(async () => {
      const { result, witnesses, evidence } = await compareWitnessViews(noteOf(vector, item), policyOf(vector, item.policy), { prefixes: new Map(urls), clock: () => at(vector, item),
        readTile: (path, { root }) => filesByRoot(vector, root).get(path), signal: new AbortController().signal });
      return { expected: result, witnesses: witnesses.map(witness => witness.result), evidence: evidence.map(({ sources }) => sources.map(label)) };
    });
    return open(Object.keys(item.views), []);
  },
  // `spkiHex` is another public key, and `emptyKey` an object without members in its place.
  logSignatureStatus: (vector, item) => coded(() => {
    const key = item.logKey === null ? null : { ...keyOf(vector, item.logKey), ...(item.name !== undefined && { name: item.name }),
      ...(item.spkiHex && { publicKey: publicKeyOf(item) }), ...(item.emptyKey && { publicKey: {} }) };
    const { status } = logSignatureStatus(parseCheckpointEnvelope(noteOf(vector, item)), [key], { at: at(vector, item), ...(item.maxFutureSkew !== undefined && { maxFutureSkew: valueOf(item.maxFutureSkew) }) });
    return { expected: status.toUpperCase() };
  }),
  postAddCheckpoint: (vector, item) => withServer(replyOf(vector, item), url => coded(async () => {
    const { status } = await postAddCheckpoint(url, requestOf(vector, item), { ...keyOf(vector, item.witness ?? 'witness'), at: at(vector, item) });
    return { expected: `HTTP_${status}` };
  })),
  parseCheckpointEnvelope: (vector, item) => coded(() => ({ expected: 'VALID', size: parseCheckpointEnvelope(noteOf(vector, item)).size.toString() })),
  parseAddCheckpointRequest: (vector, item) => coded(() =>
    ({ expected: 'VALID', hashes: parseAddCheckpointRequest(`old 1\n${item.proof.map(text => text + '\n').join('')}\n${noteOf(vector, item)}`).proof.length })),
  assertCheckpointLogSignature: (vector, item) => coded(() => {
    const [, name, payload] = textOfLine(vector, item.line).trimEnd().split(' ');
    assertCheckpointLogSignature(noteOf(vector, item), { name, keyID: Buffer.from(payload, 'base64').subarray(0, 4) });
    return { expected: 'PRESENT' };
  }),
  // One key under other names.
  selectMlDsa87Key: (vector, item) => coded(() => {
    const { name, publicKey } = keyOf(vector, 'witness');
    selectMlDsa87Key(name, mlDsa87KeyID(name, publicKey), item.names.map(other => ({ name: other, publicKey })));
    return { expected: 'SELECTED' };
  }),
  verifySubtreeSignatures: (vector, item) => coded(() => {
    verifySubtreeSignatures({ origin: item.origin, start: 0n, end: 1n, root: hex(vector.checkpoints[item.checkpoint].rootHex) }, [], policyOf(vector, item.policy));
    return { expected: 'VALID' };
  }),
  compareCheckpoints: (vector, item) => coded(async () => ({ expected: (await compareCheckpoints(noteOf(vector, item.stored), noteOf(vector, item.received), policyOf(vector, item.policy),
    { at: at(vector, item), readTile: noTile })).result })),
  verifyInconsistency: (vector, item) => coded(() => {
    verifyInconsistency(evidenceOf(vector, item), policyOf(vector, item.policy));
    return { expected: 'HOLDS' };
  }),
  witnessFaults: (vector, item) => coded(() => ({ expected: 'DONE', faults: witnessFaults(evidenceOf(vector, item), policyOf(vector, item.policy)).witnesses.map(({ faults }) => faults) })),
  publishCheckpoint: (vector, item) => coded(async () => {
    const { checkpoint, published, quorumMet } = await publishForCase(item.id, noteOf(vector, item.next), policyOf(vector, item.policy), { clock: () => at(vector, item), ...(item.attempts && { attempts: item.attempts }) },
      { read: () => item.stored ? noteOf(vector, item.stored) : null, replace: () => true });
    return { expected: published ? 'PUBLISHED' : 'KEPT', quorumMet, ...(item.countBytes && { noteBytes: Buffer.byteLength(checkpoint) }), noteLines: linesOf(vector, checkpoint) };
  }),
  // The state can have files of its own. The public files are those of the last checkpoint.
  checkLogState: (vector, item) => coded(async () => {
    const { checkpoint, size, files = {} } = item.state, { size: ownSize, rootHex } = vector.checkpoints[checkpoint];
    const state = { size: BigInt(size ?? ownSize), root: hex(rootHex), files: Object.entries(files).map(([path, octets]) => ({ path, bytes: Buffer.alloc(octets) })) };
    const written = filesByRoot(vector, hex(vector.checkpoints[item.notes.at(-1).checkpoint].rootHex));
    const { result } = await checkLogState(state, item.notes.map(note => noteOf(vector, note)), policyOf(vector, item.policy), { readFile: path => written.get(path) ?? null });
    return { expected: result };
  }),
  // The witness has no record.
  async checkWitnessState(vector, item) {
    const logKeys = origin => [keyOf(vector, Object.keys(vector.keys).find(id => vector.keys[id].name === origin))];
    try {
      const { result } = await checkWitnessState(null, item.notes.map(note => noteOf(vector, note)), { ...keyOf(vector, 'witness'), logKeys }, { readTile: () => null });
      return { expected: result };
    } catch (error) { return { expected: error.code ?? error.name, ...(error.fault && { fault: error.fault }) }; }
  },
  async commitAppend(vector, item, signature) {
    const stateOf = ({ checkpoint, size }) => ({ size: BigInt(size ?? vector.checkpoints[checkpoint].size), root: hex(vector.checkpoints[checkpoint].rootHex) });
    let state = { ...stateOf(item.state), files: [] };
    const files = filesByRoot(vector, state.root), { origin } = vector.checkpoints[item.state.checkpoint];
    const store = { read: () => state, replace: (previous, next) => { state = next; return true; }, readFile: path => files.get(path) ?? null,
      writeFile: (path, bytes) => { files.set(path, bytes); return true; }, publish: () => true };
    try {
      const { size, published } = await commitAppend(item.entries.map(entry => Buffer.from(entry)), { origin, publicKey: keyOf(vector, item.logKey).publicKey, sign: input => signature(item.logKey, input),
        clock: () => at(vector, item), ...(item.previous && { repeat: { previous: stateOf(item.previous) } }) }, store);
      return { expected: 'DONE', size: size.toString(), published };
    } catch (error) { return { expected: error.code ?? error.name, entries: error.entries }; }
  },
  quorumIntersection: (vector, { id, policy }) => {
    const counting = countingForCase(id);
    const { minKeys, minNames } = removeCountMarker(quorumIntersection(policyOf(vector, policy, '', counting)), counting);
    return { expected: 'DONE', minKeys, minNames };
  },
  formatTilePath: (vector, { level, index }) => coded(() => ({ expected: 'VALID', path: formatTilePath({ level, index: BigInt(index) }) })),
  // A bundle with one entry of `octets` octets.
  entriesFromTiles: (vector, { octets }) => coded(() => {
    const { root, files } = treeOf([Buffer.alloc(octets, 1)]);
    return { expected: 'VALID', entryBytes: entriesFromTiles({ size: 1n, root }, 0n, 1n, files).map(({ entry }) => entry.length) };
  }),
  // Adds an entry to a tree of one entry. The last octet of the file `changed` is another one.
  appendEntries: (vector, { changed }) => coded(() => {
    const { root, files } = treeOf([Buffer.from('entry')]);
    if (changed) {
      const bytes = Buffer.from(files.get(changed));
      bytes[bytes.length - 1] ^= 1;
      files.set(changed, bytes);
    }
    return { expected: 'VALID', size: appendEntries({ size: 1n, root }, [Buffer.from('new')], files).size.toString() };
  }),
  readTile: (vector, item) => withServer(item.replies.map(({ octets, ...reply }) => ({ ...reply, body: Buffer.alloc(octets, 1) })), (url, bodies) => coded(async () => {
    const bytes = await createTileReader(url, { signal: new AbortController().signal }).readTile(item.path);
    return { expected: 'VALID', bytes: bytes.length };
  }, () => ({ requests: bodies.length }))),
  parseTlogProof: (vector, item) => coded(() => ({ expected: 'VALID', index: parseTlogProof(Buffer.from(`${item.header}\nindex 0\n\n${noteOf(vector, item)}`)).index.toString() })),
};
for (const call of Object.keys(adders)) runners[call] = add;

export const runCase = (vector, item, signature = storedSignature(vector)) => runners[item.call](vector, item, signature);
