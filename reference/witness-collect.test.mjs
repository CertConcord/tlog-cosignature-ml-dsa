import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { subtreeInput } from './extension.mjs';
import { parseTilePath } from './tlog-tiles.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { buildNote, lineOf, listen, runCase, sha } from './witness-collect-fixtures.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { collectWitnessLines } from './witness-collect.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/witness-collect.json'));
const byID = id => vector.cases.find(item => item.id === 'witness-collect-' + id);
const fields = ['expected', 'requests', 'tileReads', 'noteSha256', 'counted', 'witnesses'];
const recorded = item => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.equal(vector.cases.length, 44);
for (const item of vector.cases) test(item.id, { timeout: 30000 }, async () => {
  const replay = () => runCase(vector, item);
  const expected = recorded(item);
  assert.deepEqual(await replay(), expected);
  await checkCountingDefault(item.id, expected, replay);
});

test('the source vectors of the witness collection cases are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest, path);
});

test('the order of arrival does not change the checkpoint', () => {
  assert.equal(byID('first-witness-answers-first').noteSha256, byID('second-witness-answers-first').noteSha256);
});

test('a witness request has the checkpoint text and the log line only', () => {
  const item = byID('unlisted-line-in-checkpoint');
  const request = 'old 0\n\n' + buildNote(vector, { ...item, lines: ['log-next'] });
  assert.deepEqual(item.requests, { w1: [sha(request)], w2: [sha(request)] });
  const note = buildNote(vector, item);
  assert.equal(item.noteSha256, sha(note + lineOf(vector, 'w1') + lineOf(vector, 'w2')));
});

test('settings and clock values are checked', async () => {
  const note = buildNote(vector, { checkpoint: 'next', lines: ['log-next'] });
  const rotation = JSON.parse(read('vectors/key-rotation.json'));
  const policy = parseTlogPolicy(Buffer.from(`log ${verifierKey(rotation.keys['rotation-log'])}\nquorum none\n`));
  const { signal } = new AbortController(), settings = { clock: () => vector.at, readTile: () => assert.fail(), signal };
  for (const change of [{ signal: undefined }, { signal: {} }, { clock: vector.at }, { readTile: undefined }, { maxFutureSkew: -1 },
    ...[1, 0, -1, 17, 2.5, NaN, '4', 4n, null].map(attempts => ({ attempts })), ...[null, 1, 'true'].map(keepLines => ({ keepLines }))])
    await assert.rejects(collectWitnessLines(note, policy, { ...settings, ...change }), { code: 'WITNESS_COLLECT_SETTINGS' });
  await assert.rejects(collectWitnessLines(note, policy), { code: 'WITNESS_COLLECT_SETTINGS' });
  for (const at of [-1, 1.5, '1700000100', undefined])
    await assert.rejects(collectWitnessLines(note, policy, { ...settings, clock: () => at }), { code: 'WITNESS_COLLECT_CLOCK' });
  await assert.rejects(collectWitnessLines(note, { ...policy }, settings), { code: 'TLOG_POLICY' });
  const result = await collectWitnessLines(note, policy, settings);
  assert.deepEqual([result.note, result.quorumMet, result.witnesses], [note, true, []]);
});

test('a proof of 64 hashes is not sent', async () => {
  // All 2^63 + 1 leaves are equal, so a complete subtree of height h has the hash full[h].
  const hash = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
  const full = [hash(Buffer.from([0]))];
  for (let h = 1; h <= 63; h++) full.push(hash(Buffer.from([1]), full[h - 1], full[h - 1]));
  const size = 2n ** 63n + 1n, root = hash(Buffer.from([1]), full[63], full[0]), origin = 'log.example/large';
  const log = generateKeyPairSync('ml-dsa-87'), witness = generateKeyPairSync('ml-dsa-87'), stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(vector.at));
  const signature = sign(null, subtreeInput({ name: origin, origin, start: 0n, end: size, root, timestamp: BigInt(vector.at) }), { key: log.privateKey, context: Buffer.alloc(0) });
  const note = `${origin}\n${size}\n${root.toString('base64')}\n\n\u2014 ${origin} ${Buffer.concat([mlDsa87C2spKeyID(origin, log.publicKey), stamp, signature]).toString('base64')}\n`;
  let requests = 0, recorded = 1;
  const server = createServer((request, response) => {
    requests++;
    request.resume();
    request.on('end', () => response.writeHead(409, { 'content-type': 'text/x.tlog.size' }).end(`${recorded}\n`));
  });
  await listen(server);
  try {
    const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, log.publicKey)}\n` +
      `witness w ${mlDsa87WitnessVerifierKey('witness.example/w', witness.publicKey)} http://127.0.0.1:${server.address().port}\nquorum w\n`));
    const readTile = path => { const { level, width } = parseTilePath(path); return Buffer.concat(Array(width).fill(full[8 * level])); };
    const collect = async () => (await collectWitnessLines(note, policy, { clock: () => vector.at, readTile, signal: AbortSignal.timeout(20000) })).witnesses[0].result;
    assert.equal(await collect(), 'WITNESS_PROOF_LIMIT');
    assert.equal(requests, 1);
    // From size two the proof has 63 hashes and is sent.
    recorded = 2;
    assert.equal(await collect(), 'WITNESS_CONFLICT');
    assert.equal(requests, 3);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
