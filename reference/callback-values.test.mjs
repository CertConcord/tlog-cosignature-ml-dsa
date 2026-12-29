// Changes each value that a callback got or gave, at several times, and compares the result and
// all writes with those of an unchanged run. A change to a value that the callback got has no
// effect. One to a value that it gave has none after the function has used the value. Before that,
// the call can also be refused, or have the result of a value that was given with the change.
// A result does not change after it was given. The keys are made in memory.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, KeyObject, sign as nativeSign } from 'node:crypto';
import { createServer } from 'node:http';
import test, { after } from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import { commitAddCheckpoint, commitThenSign } from './add-checkpoint-commit.mjs';
import { processAddCheckpointBytes } from './add-checkpoint.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { buildTree } from './checkpoint-follow-fixtures.mjs';
import { compareCheckpoints } from './checkpoint-follow.mjs';
import { mlDsa87KeyID, subtreeInput } from './extension.mjs';
import { processSignSubtreeBytes } from './http.mjs';
import { collectSubtreeSignatures } from './subtree-collect.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { formatTlogProof, parseTlogProof, tlogLeafHash } from './tlog-proof.mjs';
import { renewTlogProof } from './tlog-proof-renewal.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { checkLogFiles } from './tlog-files.mjs';
import { checkLogState } from './tlog-restore.mjs';
import { appendEntries, consistencyProofFromTiles, inclusionProofFromTiles, parseEntriesPath, requiredAppendFiles, requiredTiles, subtreeProofFromTiles } from './tlog-tiles.mjs';
import { encodeSubtreeRequest } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { checkWitnessState } from './witness-restore.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const at = 1700000100, origin = 'log.example/callbacks', wname = 'witness.example/w1';
const key = Object.fromEntries(['log', 'old', 'w', 'wold'].map(id => [id, generateKeyPairSync('ml-dsa-87')]));
const memo = new Map();
const signOf = (id, input) => {
  const place = id + input.toString('hex');
  if (!memo.has(place)) memo.set(place, nativeSign(null, input, { key: key[id].privateKey, context: Buffer.alloc(0) }));
  return Buffer.from(memo.get(place));
};

// ---- values
const isPlain = value => value !== null && typeof value === 'object' && !(value instanceof KeyObject);
function clone(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return Buffer.from(value);
  if (Array.isArray(value)) return value.map(clone);
  if (value instanceof Map) return new Map([...value].map(([a, b]) => [clone(a), clone(b)]));
  return isPlain(value) ? Object.fromEntries(Object.entries(value).map(([name, item]) => [name, clone(item)])) : value;
}
function change(value) {
  if (Buffer.isBuffer(value)) value.fill(0xaa);
  else if (Array.isArray(value)) { value.forEach(change); try { value.length = 0; } catch { /* frozen */ } }
  else if (isPlain(value)) for (const [name, item] of Object.entries(value)) {
    change(item);
    try { if (typeof item === 'bigint') value[name] = item + 1n; else if (typeof item === 'string') value[name] = 'changed'; else if (Array.isArray(item)) value[name] = []; } catch { /* frozen */ }
  }
}
const holds = value => Buffer.isBuffer(value) || Array.isArray(value) && value.length > 0 || isPlain(value) && !Array.isArray(value);
const flat = value => Buffer.isBuffer(value) ? value.toString('hex') : typeof value === 'bigint' ? `${value}n` : Array.isArray(value) ? value.map(flat)
  : isPlain(value) ? Object.fromEntries(Object.entries(value).filter(([name]) => name !== 'cause').map(([name, item]) => [name, flat(item)])) : value;

// ---- one run
const micro = Array.from({ length: 12 }, (_, i) => `micro-${i + 1}`);
// 'next' is the start of the next callback. At 'before' the callback has not yet given its value.
const inTimes = ['before', ...micro, 'immediate', 'next'], outTimes = ['after', ...micro, 'immediate', 'next'];
let plan, log, seen, waiting;
function schedule(value, time) {
  if (time === 'before' || time === 'after') change(value);
  else if (time === 'immediate') setImmediate(() => change(value));
  else if (time === 'next') waiting.push(value);
  else { let step = Promise.resolve(); for (let i = 1; i < Number(time.slice(6)); i++) step = step.then(() => {}); step.then(() => change(value)); }
}
// `job` gives a new value each time and works on copies only.
const callback = (site, job, { sync = false } = {}) => (...args) => {
  for (const value of waiting.splice(0)) change(value);
  const number = seen[site] = (seen[site] ?? 0) + 1;
  log.push([site, flat(clone(args))]);
  const given = clone(job(...clone(args)));
  if (plan.sites) {
    const facts = plan.sites[site] ?? { in: false, out: false };
    plan.sites[site] = { in: facts.in || holds(given), out: facts.out || args.some(holds) };
  }
  if (plan.site === site && plan.direction === 'shared' && given !== null) {
    plan.buffer ??= Buffer.alloc(1 << 16);
    given.copy(plan.buffer.fill(0));
    return Promise.resolve(plan.buffer.subarray(0, given.length));
  }
  if (plan.site === site && (plan.call === 'all' || plan.call === number)) schedule(plan.direction === 'out' ? args : given, plan.time);
  return sync ? given : Promise.resolve(given);
};

// ---- trees and notes
const prefix = 'certconcord-callbacks-', trees = new Map();
const tree = size => { if (!trees.has(size)) trees.set(size, { size: BigInt(size), ...buildTree(prefix, { kind: 'records', size: String(size) }) }); return trees.get(size); };
const stamp = (time = at) => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(time)); return bytes; };
function line(size, name, id, keyID, time = at, start = 0n, end = tree(size).size, root = tree(size).root) {
  const input = subtreeInput({ name, origin, start, end, root, timestamp: BigInt(time) });
  return `\u2014 ${name} ${Buffer.concat([keyID(name, key[id].publicKey), stamp(time), signOf(id, input)]).toString('base64')}\n`;
}
const body = size => `${origin}\n${size}\n${tree(size).root.toString('base64')}\n\n`;
const logLine = size => line(size, origin, 'log', mlDsa87C2spKeyID), witLine = (size, name = wname) => line(size, name, 'w', mlDsa87KeyID);
const note = (size, ...lines) => body(size) + logLine(size) + lines.join('');
const hashTile = size => path => tree(size).read(path);
const record = (size, time = at - 50) => ({ origin, size: BigInt(size), root: tree(size).root, timestamp: BigInt(time) });

// ---- server for the network functions: w1 has size 3 and signs, and serves the note of size 300
const server = createServer(async (request, response) => {
  const parts = [];
  for await (const part of request) parts.push(part);
  const bytes = Buffer.concat(parts), settings = { name: wname, publicKey: key.w.publicKey, at, sign: input => signOf('w', input) };
  if (request.url.endsWith('/add-checkpoint')) {
    const answer = processAddCheckpointBytes(bytes, { ...settings, logKeys: name => [{ name, publicKey: key.log.publicKey }], latest: () => record(3) });
    response.writeHead(answer.status, answer.contentType ? { 'content-type': answer.contentType } : {});
    response.end(answer.body);
  } else if (request.url.endsWith('/sign-subtree')) {
    const answer = processSignSubtreeBytes(bytes, { ...settings, maxFutureSkew: 30, originKnown: () => true });
    response.writeHead(answer.status);
    response.end(answer.body);
  } else response.end(note(300, witLine(300)));
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
after(() => { server.closeAllConnections(); server.close(); });
const address = `http://127.0.0.1:${server.address().port}`;
const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, key.log.publicKey)}\nwitness w1 ${mlDsa87WitnessVerifierKey(wname, key.w.publicKey)} ${address}\nquorum w1\n`));
const logOnly = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, key.log.publicKey)}\nquorum none\n`));
const signal = () => new AbortController().signal;

// ---- a stored log state of 258 entries whose files are not yet at their public paths
const entry = i => Buffer.from(`entry-${i}`), entries = (from, to) => Array.from({ length: to - from }, (_, i) => entry(from + i));
const files = new Map(), put = (map, list) => new Map([...map, ...list.map(({ path, bytes }) => [path, bytes])]);
const append = (state, added, map) => { const { tiles: a, bundles: b } = requiredAppendFiles(state.size); return appendEntries(state, added, new Map([...a, ...b].map(({ path }) => [path, map.get(path)]))); };
const first = append({ size: 0n, root: createHash('sha256').digest() }, entries(0, 255), files);
const firstFiles = put(files, first.files), base = append(first, entries(255, 258), firstFiles), baseFiles = put(firstFiles, base.files);
const last = append(base, entries(258, 261), baseFiles), lastFiles = put(baseFiles, last.files);

function logStore(state, have) {
  const paths = new Map(have);
  return {
    read: callback('read', () => state),
    readFile: callback('readFile', path => paths.get(path) ?? null),
    writeFile: callback('writeFile', (path, bytes) => { paths.set(path, bytes); return true; }),
    replace: callback('replace', (previous, next) => { state = next; return true; }),
    publish: callback('publish', () => true),
  };
}
const logSettings = extra => ({ origin, publicKey: key.log.publicKey, clock: () => at, sign: callback('sign', input => signOf('log', input)),
  previousKey: { publicKey: key.old.publicKey, sign: callback('previousKey.sign', input => signOf('old', input)) }, record: callback('record', () => true), ...extra });
const witnessSettings = sync => ({ name: wname, publicKey: key.w.publicKey, clock: () => at, at, sign: callback('sign', input => signOf('w', input), { sync }),
  previousKey: { publicKey: key.wold.publicKey, sign: callback('previousKey.sign', input => signOf('wold', input), { sync }) },
  logKeys: callback('logKeys', name => [{ name, publicKey: key.log.publicKey }], { sync: true }) });
function witnessStore() {
  let state = record(3);
  return { read: callback('read', () => state), replace: callback('replace', (_, previous, next) => { state = next; return true; }), publish: callback('publish', () => true) };
}
const proof = consistencyProofFromTiles(tree(300), 3n, new Map(requiredTiles(300n, 0n, 3n).map(({ path }) => [path, tree(300).read(path)]))).proof;
const addRequest = () => Buffer.from(`old 3\n${proof.map(hash => hash.toString('base64') + '\n').join('')}\n${note(300)}`);
const subtree = subtreeProofFromTiles(tree(300), 0n, 256n, new Map(requiredTiles(300n, 0n, 256n).map(({ path }) => [path, tree(300).read(path)])));
const subtreeRequest = () => Buffer.from(encodeSubtreeRequest({ ...subtree, checkpoint: body(300) + witLine(300) }));

const scenarios = {
  commitAppend: () => commitAppend(entries(258, 261), logSettings(), logStore(clone(base), firstFiles)),
  'commitAppend repeat': () => commitAppend(entries(258, 261), logSettings({ repeat: { previous: { size: base.size, root: base.root } } }), logStore({ ...clone(last) }, lastFiles)),
  commitAddCheckpoint: () => commitAddCheckpoint(addRequest(), witnessSettings(true), witnessStore()),
  commitThenSign: () => commitThenSign(addRequest(), witnessSettings(false), witnessStore()),
  processAddCheckpointBytes: async () => processAddCheckpointBytes(addRequest(), { ...witnessSettings(true), latest: callback('latest', () => record(3), { sync: true }) }),
  processSignSubtreeBytes: async () => processSignSubtreeBytes(subtreeRequest(), { ...witnessSettings(true), maxFutureSkew: 30, originKnown: () => true }),
  checkLogState: () => checkLogState(null, [note(300), note(3), note(6)], policy, { readFile: callback('readFile', path => path.startsWith('tile/entries/') ? bundle(path) : hashTile(300)(path)) }),
  checkLogFiles: () => checkLogFiles(tree(300), { onFinding: callback('onFinding', () => {}),
    readFile: callback('readFile', path => path === 'tile/0/000' ? null : path.startsWith('tile/entries/') ? bundle(path) : hashTile(300)(path)) }),
  checkWitnessState: () => checkWitnessState(record(3), [note(300, witLine(300)), note(6, witLine(6))], { name: wname, publicKey: key.w.publicKey, logKeys: callback('logKeys', name => [{ name, publicKey: key.log.publicKey }], { sync: true }) },
    { readTile: callback('readTile', hashTile(300)) }),
  compareCheckpoints: () => compareCheckpoints(note(6), note(300, witLine(300)), policy, { at, readTile: callback('readTile', hashTile(300)) }),
  'compareCheckpoints fork': () => compareCheckpoints(forkNote(), note(300, witLine(300)), policy, { at, readTile: callback('readTile', hashTile(300)) }),
  compareWitnessViews: () => compareWitnessViews(note(6), policy, { prefixes: new Map([['w1', `${address}/monitor`]]), clock: () => at, signal: signal(), readTile: callback('readTile', hashTile(300)) }),
  'compareWitnessViews fork': () => compareWitnessViews(forkNote(), policy, { prefixes: new Map([['w1', `${address}/monitor`]]), clock: () => at, signal: signal(), readTile: callback('readTile', hashTile(300)) }),
  'compareWitnessViews wrong tile': () => compareWitnessViews(note(6), policy, { prefixes: new Map([['w1', `${address}/monitor`]]), clock: () => at, signal: signal(),
    readTile: callback('readTile', path => { const bytes = Buffer.from(hashTile(300)(path)); if (path === 'tile/0/000') bytes[0] ^= 1; return bytes; }) }),
  collectWitnessLines: () => collectWitnessLines(note(300), policy, { clock: () => at, signal: signal(), readTile: callback('readTile', hashTile(300)) }),
  collectSubtreeSignatures: () => collectSubtreeSignatures(note(300, witLine(300)), policy, { start: 0n, end: 256n, clock: () => at, signal: signal(), readTile: callback('readTile', hashTile(300)) }),
  renewTlogProof: () => renewTlogProof(proofOf(6, note(6), 3n), tlogLeafHash(Buffer.from(`${prefix}3`)), logOnly, { checkpoint: note(300, witLine(300)), policy, at, readTile: callback('readTile', hashTile(300)) }),
  'renewTlogProof fork': () => renewTlogProof(proofOf(1, forkNote(1, tlogLeafHash(Buffer.from('other'))), 0n), tlogLeafHash(Buffer.from('other')), logOnly, { checkpoint: note(300, witLine(300)), policy, at, readTile: callback('readTile', hashTile(300)) })
    .catch(error => { if (!error.evidence) throw error; return error.evidence; }),
  publishCheckpoint: () => { let text = note(6, witLine(6)); return publishCheckpoint(note(300, witLine(300)), policy, { clock: () => at, readTile: callback('readTile', hashTile(300)) },
    { read: callback('read', () => text), replace: callback('replace', (_, next) => { text = next; return true; }) }); },
};
function bundle(path) {
  const { index, width } = parseEntriesPath(path);
  return Buffer.concat(Array.from({ length: width }, (_, i) => { const bytes = Buffer.from(`${prefix}${Number(index) * 256 + i}`), size = Buffer.alloc(2); size.writeUInt16BE(bytes.length); return Buffer.concat([size, bytes]); }));
}
function proofOf(size, checkpoint, index) {
  const { proof: path } = inclusionProofFromTiles(tree(size), index, new Map(requiredTiles(BigInt(size), index, index + 1n).map(({ path }) => [path, tree(size).read(path)])));
  return parseTlogProof(formatTlogProof({ index, proof: path, checkpoint }));
}
function forkNote(size = 6, root = Buffer.alloc(32, 7)) {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root, timestamp: BigInt(at) });
  return `${origin}\n${size}\n${root.toString('base64')}\n\n\u2014 ${origin} ${Buffer.concat([mlDsa87C2spKeyID(origin, key.log.publicKey), stamp(), signOf('log', input)]).toString('base64')}\n`;
}

async function run(next) {
  plan = next; log = []; seen = {}; waiting = [];
  let given;
  try { given = { value: await scenarios[plan.scenario]() }; } catch (error) {
    if (typeof error.code !== 'string') throw error;
    given = { error: error.code, ...error };
  }
  const outcome = flat(given);
  const writes = log.filter(([site]) => ['replace', 'writeFile', 'publish', 'record', 'onFinding'].includes(site)), calls = seen;
  // Changes that are still planned do not reach the next run, and do not change a result that was given.
  for (const value of waiting.splice(0)) change(value);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(flat(given), outcome);
  return { outcome, writes, calls };
}

// The files of one check are used when all of them are there, so a file can be asked for while an
// earlier one is still needed. The functions listed here copy each file before they ask for the next.
const fileSites = ['readTile', 'readFile'], copying = ['publishCheckpoint', 'checkLogFiles', 'renewTlogProof', 'renewTlogProof fork'];
const keepsFiles = (scenario, site) => fileSites.includes(site) && !copying.includes(scenario);

// The callbacks that each scenario reaches, so that none passes because it ends early.
const reached = {
  commitAppend: ['previousKey.sign', 'publish', 'read', 'readFile', 'record', 'replace', 'sign', 'writeFile'],
  'commitAppend repeat': ['previousKey.sign', 'publish', 'read', 'readFile', 'replace', 'sign', 'writeFile'],
  commitAddCheckpoint: ['logKeys', 'previousKey.sign', 'read', 'replace', 'sign'],
  commitThenSign: ['logKeys', 'previousKey.sign', 'publish', 'read', 'replace', 'sign'],
  processAddCheckpointBytes: ['latest', 'logKeys', 'previousKey.sign', 'sign'],
  processSignSubtreeBytes: ['sign'],
  checkLogState: ['readFile'],
  checkLogFiles: ['onFinding', 'readFile'],
  checkWitnessState: ['logKeys', 'readTile'],
  compareCheckpoints: ['readTile'],
  'compareCheckpoints fork': ['readTile'],
  compareWitnessViews: ['readTile'],
  'compareWitnessViews fork': ['readTile'],
  'compareWitnessViews wrong tile': ['readTile'],
  collectWitnessLines: ['readTile'],
  collectSubtreeSignatures: ['readTile'],
  renewTlogProof: ['readTile'],
  'renewTlogProof fork': ['readTile'],
  publishCheckpoint: ['read', 'readTile', 'replace'],
};
test('each scenario has its list of callbacks', () => assert.deepEqual(Object.keys(reached), Object.keys(scenarios)));

for (const scenario of Object.keys(scenarios)) test(`${scenario}: values changed after a callback`, async () => {
  const sites = {}, plain = await run({ scenario, sites });
  assert.equal(plain.outcome.error, undefined);
  assert.deepEqual(Object.keys(plain.calls).sort(), reached[scenario]);
  if (scenario.endsWith('wrong tile')) assert.deepEqual(plain.outcome.value.unverified, [{ source: Buffer.from('w1').toString('hex'), size: '300n', code: 'TLOG_TILES_ROOT', path: 'tile/0/000' }]);
  const like = ({ outcome, writes }, other) => isDeepStrictEqual([outcome, writes], [other.outcome, other.writes]);
  // One buffer for all files: the functions that copy each file work, and the others refuse these tiles.
  for (const site of fileSites.filter(name => sites[name])) {
    const { outcome, writes } = await run({ scenario, site, direction: 'shared' });
    if (!keepsFiles(scenario, site)) assert.deepEqual([outcome, writes], [plain.outcome, plain.writes]);
    else assert.match(JSON.stringify(outcome), /"TLOG_TILES_ROOT"/);
  }
  for (const [site, facts] of Object.entries(sites)) for (const call of ['all', ...Array.from({ length: Math.min(plain.calls[site], 12) }, (_, i) => i + 1)]) {
    if (facts.out) for (const time of outTimes) {
      const changed = await run({ scenario, site, direction: 'out', call, time });
      assert.deepEqual([changed.outcome, changed.writes], [plain.outcome, plain.writes], `${site} ${call} ${time}: a value that the callback got`);
    }
    if (!facts.in) continue;
    // A value that the callback gave is used as it was, or as if it had been given with the change, or refused.
    const early = await run({ scenario, site, direction: 'in', call, time: 'before' });
    for (const time of inTimes.slice(1)) {
      const changed = await run({ scenario, site, direction: 'in', call, time });
      if (time === 'immediate' || time === 'next' && !keepsFiles(scenario, site)) {
        assert.deepEqual([changed.outcome, changed.writes], [plain.outcome, plain.writes], `${site} ${call} ${time}: a value that the callback gave`);
        continue;
      }
      const refused = changed.outcome.error !== undefined && isDeepStrictEqual(changed.writes, plain.writes.slice(0, changed.writes.length));
      assert.ok(like(changed, plain) || like(changed, early) || refused, `${site} ${call} ${time}: a value that the callback gave, ${JSON.stringify(changed.outcome).slice(0, 200)}`);
    }
  }
});
