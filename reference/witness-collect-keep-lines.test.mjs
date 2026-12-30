import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { listen, runCase, sha } from './witness-collect-fixtures.mjs';
import { collectWitnessLines } from './witness-collect.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/witness-collect-keep-lines.json'));
const fields = ['expected', 'requests', 'tileReads', 'noteSha256', 'counted', 'witnesses'];

assert.equal(vector.cases.length, 33);
for (const item of vector.cases) test(item.id, { timeout: 30000 }, async () => {
  const replay = () => runCase(vector, item);
  const expected = Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));
  assert.deepEqual(await replay(), expected);
  await checkCountingDefault(item.id, expected, replay);
});

test('the source vectors of the cases with kept lines are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest, path);
});

const { at } = vector, origin = 'log.example/keep', names = ['w1', 'w2', 'w3'];
const logKey = generateKeyPairSync('ml-dsa-87'), witnessKeys = names.map(() => generateKeyPairSync('ml-dsa-87'));
const files = new Map(), notes = {};
let state = null;
const logStore = { read: async () => state, readFile: async path => files.get(path) ?? null, publish: async () => true,
  writeFile: async (path, bytes) => { files.set(path, bytes); return true; }, replace: async (_, next) => { state = next; return true; } };
for (const count of [300, 5, 5]) {
  const { size, checkpoint } = await commitAppend(Array.from({ length: count }, (_, i) => Buffer.from(`${files.size}-${i}`)),
    { origin, publicKey: logKey.publicKey, sign: async input => signRaw(null, input, logKey.privateKey), clock: () => at }, logStore);
  notes[size] = checkpoint;
}

// Three witnesses that keep their state. `down` has the ones that answer 503.
async function withWitnesses(action) {
  const down = new Set(), requests = [], servers = [], lines = [];
  for (const [i, id] of names.entries()) {
    const { publicKey, privateKey } = witnessKeys[i], name = `witness.example/${id}`;
    let record = { size: 0n, timestamp: 0n };
    const server = createServer(async (request, response) => {
      const parts = [];
      for await (const part of request) parts.push(part);
      requests.push(id);
      if (down.has(id)) { response.writeHead(503).end(); return; }
      const answer = processAddCheckpoint(Buffer.concat(parts).toString(), { name, publicKey, at, logKeys: () => [{ name: origin, publicKey: logKey.publicKey }],
        latest: () => record, sign: input => signRaw(null, input, privateKey) });
      if (answer.record) record = answer.record;
      response.writeHead(answer.status, answer.contentType ? { 'content-type': answer.contentType } : {}).end(answer.body);
    });
    await listen(server);
    servers.push(server);
    lines.push(`witness ${id} ${mlDsa87WitnessVerifierKey(name, publicKey)} http://127.0.0.1:${server.address().port}`);
  }
  const policy = parseTlogPolicy(Buffer.from([`log ${mlDsa87C2spVerifierKey(origin, logKey.publicKey)}`, ...lines, 'group q all w1 w2 w3', 'quorum q', ''].join('\n')));
  let stored = null;
  const store = { read: async () => stored, replace: async (previous, next) => { if (stored !== previous) return false; stored = next; return true; } };
  const collect = (note, more = {}) => collectWitnessLines(note, policy, { clock: () => at, readTile: async path => files.get(path), signal: AbortSignal.timeout(20000), ...more });
  const publish = note => publishCheckpoint(note, policy, { clock: () => at, largerTreeNotCompared: true }, store);
  try {
    await action({ down, requests, policy, collect, publish, stored: () => stored });
  } finally { for (const server of servers) { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); } }
}
const results = ({ witnesses }) => witnesses.map(({ result }) => result);

test('two incomplete collections give a checkpoint that can be published', { timeout: 60000 }, async () => {
  for (const keepLines of [true, false]) await withWitnesses(async ({ down, requests, policy, collect, publish, stored }) => {
    const first = await collect(notes[300]);
    assert.equal((await publish(first.note)).quorumMet, true);

    down.add('w3');
    const one = await collect(notes[305]);
    assert.deepEqual(results(one), ['ADDED', 'ADDED', 'ADD_CHECKPOINT_HTTP_STATUS']);
    // The public checkpoint has a quorum, so these lines are not stored there.
    assert.equal((await publish(one.note)).published, false);
    assert.equal(stored(), first.note);

    down.clear();
    down.add('w1');
    requests.length = 0;
    const two = await collect(keepLines ? one.note : notes[305], { keepLines });
    assert.equal(two.quorumMet, keepLines);
    assert.equal((await publish(two.note)).published, keepLines);
    assert.equal(stored(), keepLines ? two.note : first.note);
    if (!keepLines) return;
    assert.deepEqual(results(two), ['KEPT', 'KEPT', 'ADDED']);
    assert.deepEqual([...new Set(requests)], ['w3']);
    assert.ok(two.note.startsWith(one.note));
    assert.equal(verifyCheckpointPolicy(two.note, policy, { at }).witnesses.length, 3);
  });
});

test('a larger checkpoint that is published between two calls stays', { timeout: 60000 }, async () => {
  await withWitnesses(async ({ down, collect, publish, stored }) => {
    down.add('w3');
    const one = await collect(notes[305]);
    down.clear();
    // All witnesses sign the larger one, also w1 and w2, whose lines for 305 stay valid.
    const larger = await collect(notes[310]);
    assert.equal((await publish(larger.note)).quorumMet, true);
    const two = await collect(one.note, { keepLines: true });
    assert.deepEqual(results(two), ['KEPT', 'KEPT', 'WITNESS_AHEAD']);
    assert.equal(two.note, one.note);
    assert.equal((await publish(two.note)).published, false);
    assert.equal(stored(), larger.note);
  });
  // w3 has not signed the larger one, so the smaller one gets its quorum and is still not published.
  await withWitnesses(async ({ down, collect, publish, stored }) => {
    down.add('w3');
    const one = await collect(notes[305]);
    await publish(notes[310]);
    down.clear();
    const two = await collect(one.note, { keepLines: true });
    assert.equal(two.quorumMet, true);
    assert.equal((await publish(two.note)).published, false);
    assert.equal(stored(), notes[310]);
  });
});

test('lines stay in a checkpoint with an extension line, which a witness line does not cover', { timeout: 30000 }, async () => {
  const { bodies, lines, vkeys } = JSON.parse(read('vectors/tlog-policy.json')), requests = [];
  const server = createServer(async (request, response) => {
    const parts = [];
    for await (const part of request) parts.push(part);
    requests.push(Buffer.concat(parts).toString());
    response.writeHead(200).end(lines.a87);
  });
  await listen(server);
  try {
    const url = `http://127.0.0.1:${server.address().port}`, head = `${bodies.one}\n`;
    const policy = parseTlogPolicy(Buffer.from(`log ${vkeys['log-ed']}\nwitness a ${vkeys.a87} ${url}\nwitness d ${vkeys.d44} ${url}/d\ngroup q all a d\nquorum q\n`), { countMlDsa44: true });
    // The line of d was made for the text without the extension line.
    const result = await collectWitnessLines(head + lines['a87-future'] + lines['ed25519-one'] + lines.d44, policy,
      { clock: () => at, readTile: () => assert.fail(), keepLines: true, signal: AbortSignal.timeout(20000) });
    assert.deepEqual([results(result), result.quorumMet], [['ADDED', 'KEPT'], true]);
    assert.equal(result.note, head + lines.a87 + lines['ed25519-one'] + lines.d44);
    assert.deepEqual(requests, [`old 0\n\n${head}${lines['ed25519-one']}`]);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
