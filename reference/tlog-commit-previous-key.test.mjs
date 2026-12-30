import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { sha } from './checkpoint-follow-fixtures.mjs';
import { subtreeInput } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { expectedOf, linesOf, publicKeyOf, runCase, runSettingsCase } from './tlog-commit-fixtures.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';
import { collectWitnessLines } from './witness-collect.mjs';
import { listen } from './witness-collect-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/tlog-commit-previous-key.json')), { origin, at } = vector;
const sources = Object.fromEntries(Object.keys(vector.sourceVectors).map(path => [path, JSON.parse(read(path))]));
const signatures = new Map(Object.entries(vector.lines).map(([id, { key, size, rootHex, timestamp, text }]) => {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [`${key} ${input.toString('hex')}`, { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = (input, key) => signatures.get(`${key} ${input.toString('hex')}`) ?? assert.fail('unplanned signature input');
const policyOf = (keys, rest = 'quorum none\n') => parseTlogPolicy(Buffer.from(keys.map(key => `log ${mlDsa87C2spVerifierKey(origin, key)}\n`).join('') + rest));
const accepts = (note, key) => {
  try { verifyCheckpointPolicy(note, policyOf([key]), { at, maxFutureSkew: 30 }); return true; }
  catch ({ code }) { assert.equal(code, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED'); return false; }
};

assert.equal(vector.cases.length, 34);
const orders = vector.cases.filter(({ steps }) => steps);
for (const item of orders) test(item.id, async () => {
  const { outcome, notes } = await runCase(vector, item, signer);
  const published = notes.map(note => {
    const { size, root } = parseCheckpointEnvelope(note);
    return linesOf(vector, { size: String(size), rootHex: root.toString('hex') }, note);
  });
  // A reader that admits one key accepts exactly the checkpoints with a line of that key.
  for (const [i, note] of notes.entries()) for (const name of ['new', 'old'])
    assert.equal(accepts(note, publicKeyOf(vector.keys[name])), published[i].some(id => vector.lines[id].key === name));
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) answer.checkpoint = linesOf(vector, answer, answer.checkpoint);
  assert.deepEqual({ ...outcome, published }, { answers: item.answers, events: item.events, published: item.published });
  assert.equal(expectedOf(outcome), item.expected);
  // The property of draft section 5. The lines of a call have one time.
  if (Object.values(item.calls).every(({ keys }) => keys.length === 2)) {
    const given = [...published, ...Object.values(item.answers).map(answer => answer?.checkpoint).filter(Boolean)];
    for (const ids of given) {
      assert.deepEqual(ids.map(id => vector.lines[id].key), ['new', 'old']);
      assert.equal(vector.lines[ids[0]].timestamp, vector.lines[ids[1]].timestamp);
    }
  }
});

for (const item of vector.cases.filter(({ steps }) => !steps)) test(item.id, async () => {
  assert.deepEqual(await runSettingsCase(vector, item, sources), { expected: item.expected, calls: item.calls });
});

test('the source vectors of the settings cases are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest, path);
});

const pair = () => generateKeyPairSync('ml-dsa-87');
const [fresh, old] = [pair(), pair()];
const signWith = ({ privateKey }) => async input => signRaw(null, input, privateKey);
const entry = name => [Buffer.from(name)];
const previousKey = { publicKey: old.publicKey, sign: signWith(old) };
const settingsOf = (key, rest = {}) => ({ origin, publicKey: key.publicKey, sign: signWith(key), clock: () => at, ...rest });
const both = settingsOf(fresh, { previousKey });
const keyCount = note => parseCheckpointEnvelope(note).signatures.length;

// A log in memory. `publish` uses `publishCheckpoint` with the policy `log.policy`.
function openLog(policy) {
  const files = new Map(), log = { state: null, files, policy, public: null, served: [] };
  log.publish = note => publishCheckpoint(note, log.policy, { clock: () => at, largerTreeNotCompared: true }, {
    read: async () => log.public,
    replace: async (previous, next) => { assert.equal(previous, log.public); log.public = next; log.served.push(next); return true; },
  });
  log.store = {
    read: async () => log.state, readFile: async path => files.get(path) ?? null,
    replace: async (_, next) => { log.state = next; return true; },
    writeFile: async (path, bytes) => { files.set(path, bytes); return true; },
    publish: async (_, note) => (await log.publish(note)).published,
  };
  log.append = (entries, settings) => commitAppend(entries, settings, log.store);
  return log;
}

test('a wrong form of the old key reaches no store', async () => {
  const log = openLog(policyOf([fresh.publicKey, old.publicKey]));
  log.store.read = () => assert.fail('read');
  const { publicKey, sign } = previousKey;
  for (const value of [null, false, 'key', [], {}, { publicKey }, { sign }, { publicKey, sign: true }, { publicKey: publicKey.export({ format: 'der', type: 'spki' }), sign },
    new Proxy({ publicKey, sign }, {}), { publicKey: new Proxy(publicKey, {}), sign }, old.publicKey])
    await assert.rejects(log.append(entry('a'), settingsOf(fresh, { previousKey: value })), { code: 'TLOG_COMMIT_SETTINGS', entries: 'NOT_COMMITTED' });
  // The key object of `publicKey` in another form is still the same key.
  for (const publicKey of [fresh.publicKey, fresh.privateKey])
    await assert.rejects(log.append(entry('a'), settingsOf(fresh, { previousKey: { publicKey, sign } })), { code: 'TLOG_COMMIT_SETTINGS' });
});

test('without the old key a checkpoint has one line', async () => {
  const log = openLog(policyOf([fresh.publicKey]));
  assert.equal(keyCount((await log.append(entry('a'), settingsOf(fresh, { previousKey: undefined }))).checkpoint), 1);
  assert.equal(keyCount((await log.append(entry('b'), settingsOf(fresh))).checkpoint), 1);
});

test('a signer that changes its input does not change that of the other one', async () => {
  const log = openLog(policyOf([fresh.publicKey, old.publicKey])), inputs = [];
  const wipe = key => async input => {
    inputs.push(Buffer.from(input));
    const signature = signRaw(null, input, key.privateKey);
    input.fill(0);
    return signature;
  };
  const { checkpoint, published } = await log.append(entry('a'), { ...both, sign: wipe(fresh), previousKey: { publicKey: old.publicKey, sign: wipe(old) } });
  assert.deepEqual([keyCount(checkpoint), published], [2, true]);
  assert.deepEqual(inputs[0], inputs[1]);
});

test('each public checkpoint of a key change is accepted with either key', async () => {
  const log = openLog(policyOf([old.publicKey, fresh.publicKey]));
  await log.append(entry('a'), settingsOf(old));
  assert.deepEqual([old, fresh].map(({ publicKey }) => accepts(log.public, publicKey)), [true, false]);
  log.served.length = 0;
  // The first call has no entries: the present size gets a line of the new key.
  for (const entries of [[], entry('b'), [], entry('c')]) await log.append(entries, both);
  // The third one is written because the joined lines are in the order of the policy.
  assert.equal(log.served.length, 4);
  for (const note of log.served) assert.deepEqual([old, fresh].map(({ publicKey }) => accepts(note, publicKey)), [true, true]);
  // The old line of a size stays until the next size.
  await log.append([], settingsOf(fresh));
  assert.equal(accepts(log.public, old.publicKey), true);
  await log.append(entry('d'), settingsOf(fresh));
  assert.deepEqual([old, fresh].map(({ publicKey }) => accepts(log.public, publicKey)), [false, true]);
});

test('without the old key the public checkpoint of a key change is refused by some readers', async () => {
  const log = openLog(policyOf([old.publicKey, fresh.publicKey]));
  await log.append(entry('a'), settingsOf(old));
  await log.append(entry('b'), settingsOf(fresh));
  assert.equal(accepts(log.public, old.publicKey), false);
  await log.append(entry('c'), settingsOf(old));
  assert.equal(accepts(log.public, fresh.publicKey), false);
});

test('a policy with the new key only cannot replace a checkpoint of the old key', async () => {
  const log = openLog(policyOf([old.publicKey]));
  await log.append(entry('a'), settingsOf(old));
  log.policy = policyOf([fresh.publicKey]);
  await assert.rejects(log.append(entry('b'), both), { code: 'TLOG_COMMIT_PUBLISH', entries: 'COMMITTED', size: 2n });
  await assert.rejects(log.publish(log.public), { code: 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED' });
  log.policy = policyOf([old.publicKey, fresh.publicKey]);
  assert.equal((await log.append([], both)).published, true);
  // Now the stored checkpoint has a line of the new key.
  log.policy = policyOf([fresh.publicKey]);
  assert.equal((await log.append(entry('c'), both)).published, true);
});

test('witnesses that admit one key each cosign the checkpoint of both keys', { timeout: 30000 }, async () => {
  const witnesses = [['old', old], ['new', fresh]].map(([id, logKey]) => ({ name: `witness.example/${id}`, logKey, key: pair() }));
  const servers = [];
  try {
    for (const { name, logKey, key } of witnesses) {
      const server = createServer(async (request, response) => {
        const parts = [];
        for await (const part of request) parts.push(part);
        const { status, body, contentType } = processAddCheckpoint(Buffer.concat(parts).toString(), { name, publicKey: key.publicKey, at,
          logKeys: () => [{ name: origin, publicKey: logKey.publicKey }], latest: () => ({ size: 0n, timestamp: 0n }), sign: input => signRaw(null, input, key.privateKey) });
        response.writeHead(status, contentType ? { 'content-type': contentType } : {}).end(body);
      });
      servers.push(server);
      await listen(server);
    }
    const listed = witnesses.map(({ name, key }, i) =>
      `witness w${i} ${mlDsa87WitnessVerifierKey(name, key.publicKey)} http://127.0.0.1:${servers[i].address().port}\n`).join('') + 'group both all w0 w1\nquorum both\n';
    const collect = async (keys, settings) => {
      const log = openLog(policyOf([old.publicKey, fresh.publicKey]));
      const { checkpoint } = await log.append(entry('a'), settings);
      const { quorumMet, witnesses: reports } = await collectWitnessLines(checkpoint, policyOf(keys, listed),
        { clock: () => at, readTile: () => assert.fail('tile'), signal: AbortSignal.timeout(20000) });
      return [quorumMet, ...reports.map(({ result }) => result === 'ADDED')];
    };
    const keys = [old.publicKey, fresh.publicKey];
    assert.deepEqual(await collect(keys, both), [true, true, true]);
    assert.deepEqual(await collect(keys, settingsOf(fresh)), [false, false, true]);
    // Only the lines of log keys that the policy lists are sent.
    assert.deepEqual(await collect([old.publicKey], both), [false, true, false]);
    assert.deepEqual(await collect([fresh.publicKey], both), [false, false, true]);
  } finally {
    for (const server of servers) { server.closeAllConnections(); server.close(); }
  }
});
