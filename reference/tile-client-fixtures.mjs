// Runs the cases of vectors/tile-client.json against a loopback log. Used by the vector
// builder and the Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { buildTree } from './checkpoint-follow-fixtures.mjs';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { createTileReader } from './tile-client.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { entriesFromTiles, formatEntriesPath, formatTilePath, inclusionProofFromTiles, parseEntriesPath, removablePartialFiles, requiredEntryFiles, requiredTiles } from './tlog-tiles.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { listen } from './witness-collect-fixtures.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

export const sha = value => createHash('sha256').update(value).digest('hex');
const trees = new Map();
// Trees of different sizes have the same records, and buildTree reads any tile of them.
export function treeOf(vector, size) {
  if (!trees.has(size)) trees.set(size, buildTree(vector.recordPrefixAscii, { kind: 'records', size }));
  return trees.get(size);
}
export function fileOf(vector, path) {
  if (!path.startsWith('tile/entries/')) return treeOf(vector, 300).read(path);
  const { index, width } = parseEntriesPath(path);
  return Buffer.concat(Array.from({ length: width }, (_, i) => {
    const entry = Buffer.from(`${vector.recordPrefixAscii}${index * 256n + BigInt(i)}`), length = Buffer.alloc(2);
    length.writeUInt16BE(entry.length);
    return Buffer.concat([length, entry]);
  }));
}
// The paths of all files of a tree.
export function pathsOf(size) {
  const paths = [];
  for (let level = 0, count = size; count > 0; level++, count = Math.floor(count / 256))
    for (let index = 0; 256 * index < count; index++) {
      const file = { index: BigInt(index), width: Math.min(256, count - 256 * index) };
      paths.push(formatTilePath({ level, ...file }), ...level === 0 ? [formatEntriesPath(file)] : []);
    }
  return paths;
}

// `reply` names the status and the body: a file of the log, `length` octets of zero, or
// nothing. `add` changes its length. The other names are ways to break the response.
function answer(vector, reply, request, response, abort) {
  if (reply.close) return request.socket.destroy();
  if (reply.abort) return abort.abort();
  let body = reply.file ? fileOf(vector, reply.file) : Buffer.alloc(reply.length ?? 0);
  if (reply.add) body = reply.add < 0 ? body.subarray(0, reply.add) : Buffer.concat([body, Buffer.alloc(reply.add)]);
  if (reply.changed !== undefined) { body = Buffer.from(body); body[32 * reply.changed] ^= 1; }
  const headers = { ...reply.location && { location: reply.location }, ...(reply.gzip || reply.brokenGzip) && { 'content-encoding': 'gzip' } };
  if (reply.gzip) body = gzipSync(body);
  if (reply.cut || reply.stall) {
    response.writeHead(200, { 'content-length': body.length + 1 });
    return response.write(body, () => reply.cut ? request.socket.destroy() : setImmediate(() => abort.abort()));
  }
  response.writeHead(reply.status ?? 200, headers);
  if (!reply.endless) return response.end(body);
  // The pause lets the server see that the client has gone.
  const more = () => { if (!request.socket.destroyed) response.write(Buffer.alloc(65536), () => setImmediate(more)); };
  more();
}

// A log that answers `reply(path)`. `other` answers requests outside its prefix.
async function serve(vector, reply, abort, other) {
  const requests = [], server = createServer((request, response) => {
    if (!request.url.startsWith('/log/')) return other(request, response);
    request.resume();
    const path = request.url.slice(5);
    requests.push(`${request.method} ${path}`);
    if (request.headers['accept-encoding'] !== 'gzip, identity') requests.push('other accept-encoding');
    answer(vector, reply(path) ?? { status: 404 }, request, response, abort);
  });
  await listen(server);
  return { requests, address: `http://127.0.0.1:${server.address().port}`,
    close: () => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); } };
}
const fault = error => {
  if (typeof error.code !== 'string') throw error;
  return { expected: error.code, ...(error.path !== undefined && { failed: error.path }), ...(error.status !== undefined && { status: error.status }),
    ...(error.cause?.code && { cause: fault(error.cause) }) };
};

async function runRead(vector, item) {
  const abort = new AbortController();
  const log = await serve(vector, path => item.replies[path], abort, (_, response) => response.writeHead(500).end());
  if (item.abort) abort.abort();
  try {
    const reader = createTileReader(`${log.address}/log${item.slash ? '/' : ''}`, { signal: abort.signal });
    const result = await reader[item.function](item.path), bytes = item.function === 'readTile' ? result : result.bytes;
    return { expected: 'READ', ...(result.path && { served: result.path }), length: bytes.length, bytesSha256: sha(bytes), requests: log.requests };
  } catch (error) { return { ...fault(error), requests: log.requests }; } finally { await log.close(); }
}

const spki = hex => createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
export function noteOf(vector, id, ...signers) {
  const { size, rootHex } = vector.checkpoints[id];
  return `${vector.origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n\n${signers.map(name => vector.lines[`${name}-${id}`].text).join('')}`;
}
// Each function gets the reader and the address of the witness.
const uses = {
  async compareCheckpoints({ vector, policy, readTile }) {
    return (await compareCheckpoints(noteOf(vector, 'a200', 'log'), noteOf(vector, 'a250', 'log'), policy, { at: vector.at, readTile })).result;
  },
  async collectWitnessLines({ vector, policy, readTile, signal }) {
    const { witnesses, quorumMet } = await collectWitnessLines(noteOf(vector, 'a250', 'log'), policy, { clock: () => vector.at, readTile, signal });
    return `${witnesses[0].result}${quorumMet ? '_QUORUM' : ''}`;
  },
  async collectSubtreeSignatures({ vector, policy, readTile, signal }) {
    const { witnesses, quorumMet } = await collectSubtreeSignatures(noteOf(vector, 'a250', 'log', 'w'), policy, { start: 8n, end: 16n, clock: () => vector.at, readTile, signal });
    return `${witnesses[0].result}${quorumMet ? '_QUORUM' : ''}`;
  },
  async checkWitnessState({ vector, readTile }) {
    const { size, rootHex } = vector.checkpoints.a200, { log, w } = vector.keys;
    const record = { origin: vector.origin, size: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(vector.at) };
    return (await checkWitnessState(record, [noteOf(vector, 'a250', 'log', 'w')],
      { name: w.name, publicKey: spki(w.spkiHex), logKeys: () => [{ name: log.name, publicKey: spki(log.spkiHex) }] }, { readTile })).result;
  },
  async compareWitnessViews({ vector, policy, readTile, signal, address }) {
    return (await compareWitnessViews(noteOf(vector, 'a200', 'log'), policy, { prefixes: new Map([['w', `${address}/monitor`]]), clock: () => vector.at, readTile, signal })).result;
  },
  async entriesFromTiles({ vector, readTile, readEntries, item: { size, start, end } }) {
    const range = [BigInt(size), BigInt(start), BigInt(end)], { tiles, bundles } = requiredEntryFiles(...range), files = new Map();
    for (const { path } of tiles) files.set(path, await readTile(path));
    for (const file of bundles) { const { path, bytes } = await readEntries(file.path); files.set(path, bytes); }
    const entries = entriesFromTiles({ size: range[0], root: treeOf(vector, size).root }, range[1], range[2], files);
    return `${entries[0].entry} ${entries.length}`;
  },
  async inclusionProofFromTiles({ vector, readTile, item: { size, index } }) {
    const files = new Map();
    for (const { path } of requiredTiles(BigInt(size), BigInt(index), BigInt(index + 1))) files.set(path, await readTile(path));
    const { proof } = inclusionProofFromTiles({ size: BigInt(size), root: treeOf(vector, size).root }, BigInt(index), files);
    return sha(Buffer.concat(proof));
  },
};

async function runChain(vector, item) {
  const present = new Set(item.written.flatMap(pathsOf).filter(path => !item.missing?.includes(path)));
  const removed = item.removedBySize ? removablePartialFiles(BigInt(item.removedBySize), [...present]) : [];
  for (const path of [...removed, ...item.alsoRemoved ?? []]) present.delete(path);
  const abort = new AbortController(), signature = Buffer.from(vector.signatures['w-a250-8-16'].base64, 'base64');
  // The witness holds the checkpoint of 200 entries and signs once it gets a proof.
  let asked = 0;
  const witness = async (request, response) => {
    for await (const part of request) void part;
    if (request.url.endsWith('/checkpoint')) return response.end(noteOf(vector, 'a250', 'log', 'w'));
    if (request.url.endsWith('/sign-subtree')) return response.end(signature.toString('base64') + '\n');
    if (asked++ === 0) return response.writeHead(409, { 'content-type': 'text/x.tlog.size' }).end('200\n');
    return response.end(vector.lines['w-a250'].text);
  };
  const log = await serve(vector, path => present.has(path) ? { file: path, ...(item.replace?.path === path && { changed: item.replace.hash }) } : null, abort, witness);
  try {
    const reader = createTileReader(`${log.address}/log`, { signal: abort.signal });
    const policy = parseTlogPolicy(Buffer.from(`log ${verifierKey(vector.keys.log)}\nwitness w ${verifierKey(vector.keys.w)} ${log.address}/witness\n${
      item.function.startsWith('collect') ? 'quorum w' : 'quorum none'}\n`));
    const value = await uses[item.function]({ vector, policy, item, ...reader, signal: abort.signal, address: log.address });
    return { expected: 'ACCEPTED', result: value, requests: log.requests };
  } catch (error) { return { ...fault(error), requests: log.requests }; } finally { await log.close(); }
}

function runSettings(item) {
  try { createTileReader(item.prefix, item.noSignal ? {} : { signal: new AbortController().signal }); } catch (error) { return fault(error); }
  return { expected: 'CREATED' };
}
export const runCase = async (vector, item) => item.kind === 'read' ? runRead(vector, item) : item.kind === 'chain' ? runChain(vector, item) : runSettings(item);
export const inputOf = ({ id, expected, served, length, bytesSha256, requests, failed, status, cause, result, ...input }) => input;
