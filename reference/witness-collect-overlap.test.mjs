import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { listen, runCase } from './witness-collect-fixtures.mjs';
import { collectWitnessLines, maxCollectAttempts } from './witness-collect.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/witness-collect-overlap.json', import.meta.url)));
const fields = ['expected', 'requests', 'tileReads', 'noteSha256', 'counted', 'witnesses'];

assert.equal(vector.cases.length, 22);
for (const item of vector.cases) test(item.id, { timeout: 30000 }, async () =>
  assert.deepEqual(await runCase(vector, item), Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]))));

const { at } = vector, origin = 'log.example/real', witnessName = 'witness.example/real';
const [logKey, witnessKey] = [0, 1].map(() => generateKeyPairSync('ml-dsa-87'));
const signWith = ({ privateKey }) => async input => signRaw(null, input, privateKey);

// The checkpoints of a log after each append, and its public files.
async function openLog(counts) {
  const files = new Map(), notes = [];
  let state = null;
  const store = { read: async () => state, readFile: async path => files.get(path) ?? null, publish: async () => true,
    writeFile: async (path, bytes) => { files.set(path, bytes); return true; }, replace: async (_, next) => { state = next; return true; } };
  for (const [i, count] of counts.entries()) notes.push((await commitAppend(Array.from({ length: count }, (_, j) => Buffer.from(`${i}-${j}`)),
    { origin, publicKey: logKey.publicKey, sign: signWith(logKey), clock: () => at }, store)).checkpoint);
  return { files, notes };
}

// Runs `action` with a policy whose only witness answers with `reply(text, number of the request)`.
async function withWitness(reply, action) {
  let count = 0;
  const server = createServer(async (request, response) => {
    const parts = [];
    for await (const part of request) parts.push(part);
    const { status, contentType, body } = await reply(Buffer.concat(parts).toString(), ++count);
    response.writeHead(status, contentType ? { 'content-type': contentType } : {}).end(body);
  });
  await listen(server);
  try {
    await action(parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, logKey.publicKey)}\nwitness w ${mlDsa87WitnessVerifierKey(witnessName, witnessKey.publicKey)} http://127.0.0.1:${server.address().port}\nquorum w\n`)));
    return count;
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

function openWitness() {
  let record = { size: 0n, timestamp: 0n };
  return text => {
    const answer = processAddCheckpoint(text, { name: witnessName, publicKey: witnessKey.publicKey, at, logKeys: () => [{ name: origin, publicKey: logKey.publicKey }],
      latest: () => record, sign: input => signRaw(null, input, witnessKey.privateKey) });
    if (answer.record) record = answer.record;
    return answer;
  };
}

test('a witness that signs two smaller checkpoints in the meantime signs the larger one', { timeout: 30000 }, async () => {
  const { files, notes } = await openLog([255, 1, 40, 230]), reads = [];
  for (const [attempts, expected, requests] of [[undefined, 'ADDED', 4], [4, 'ADDED', 4], [3, 'WITNESS_CONFLICT', 3], [2, 'WITNESS_CONFLICT', 2]]) {
    const witness = openWitness();
    reads.length = 0;
    let asked = 0, policy;
    const collect = (note, more = {}) => collectWitnessLines(note, policy, { clock: () => at, readTile: async path => files.get(path), signal: AbortSignal.timeout(20000), ...more });
    await withWitness(async text => {
      // Before each request for the last checkpoint but the first one, the witness signs the next smaller one.
      if (text.includes(`${origin}\n526\n`) && asked++ > 0 && asked < 4) {
        const { result } = (await collect(notes[asked - 1])).witnesses[0];
        assert.equal(result, 'ADDED');
      }
      return witness(text);
    }, async parsed => {
      policy = parsed;
      assert.equal((await collect(notes[0])).quorumMet, true);
      const result = await collect(notes[3], { attempts, readTile: async path => { reads.push(path); return files.get(path); } });
      assert.equal(result.witnesses[0].result, expected);
      assert.equal(result.quorumMet, expected === 'ADDED');
    });
    assert.equal(asked, requests);
    assert.ok(reads.length > 1);
    assert.equal(new Set(reads).size, reads.length);
  }
});

test('a witness that reports one more each time gets no more than `attempts` requests', { timeout: 30000 }, async () => {
  const { files, notes } = await openLog([40]);
  for (const [attempts, requests] of [[undefined, 4], [2, 2], [5, 5], [maxCollectAttempts, 16]])
    assert.equal(await withWitness((_, count) => ({ status: 409, contentType: 'text/x.tlog.size', body: `${count}\n` }), async policy => {
      const { witnesses } = await collectWitnessLines(notes[0], policy, { clock: () => at, attempts, readTile: async path => files.get(path), signal: AbortSignal.timeout(20000) });
      assert.deepEqual([witnesses[0].result, witnesses[0].latestSize], ['WITNESS_CONFLICT', BigInt(requests)]);
    }), requests);
});

test('one signal limits the time of all requests together', { timeout: 30000 }, async () => {
  const { files, notes } = await openLog([40]), abort = new AbortController();
  const requests = await withWitness((_, count) => {
    if (count === 5) { abort.abort(); return new Promise(() => {}); }
    return { status: 409, contentType: 'text/x.tlog.size', body: `${count}\n` };
  }, async policy => {
    const { witnesses, quorumMet } = await collectWitnessLines(notes[0], policy, { clock: () => at, attempts: 16, readTile: async path => files.get(path), signal: abort.signal });
    assert.deepEqual([witnesses[0].result, quorumMet], ['WITNESS_ABORTED', false]);
  });
  assert.equal(requests, 5);
});
