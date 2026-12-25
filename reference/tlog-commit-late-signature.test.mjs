import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { subtreeInput } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { expectedOf, linesOf, runCase } from './tlog-commit-fixtures.mjs';
import { parseCheckpointEnvelope } from './transport.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-commit-late-signature.json', import.meta.url))), { origin, at } = vector;
const signatures = new Map(Object.entries(vector.lines).map(([id, { key, size, rootHex, timestamp, text }]) => {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [`${key} ${input.toString('hex')}`, { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = (input, key) => signatures.get(`${key} ${input.toString('hex')}`) ?? assert.fail('unplanned signature input');

assert.equal(vector.cases.length, 24);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome, notes } = await runCase(vector, item, signer);
  const published = notes.map(note => {
    const { size, root } = parseCheckpointEnvelope(note);
    return linesOf(vector, { size: String(size), rootHex: root.toString('hex') }, note);
  });
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint) answer.checkpoint = linesOf(vector, answer, answer.checkpoint);
  assert.deepEqual({ ...outcome, published }, { answers: item.answers, events: item.events, published: item.published });
  assert.equal(expectedOf(outcome), item.expected);
  // When the last signature of a checkpoint that a caller gets was complete, no larger state was stored.
  const events = outcome.events.map(event => event.split(' '));
  for (const [id, answer] of Object.entries(outcome.answers)) if (answer?.checkpoint) {
    const last = events.findLastIndex(([name, kind]) => name === id && kind.startsWith('sign'));
    for (const [, kind, size] of events.slice(0, last)) if (kind === 'replace') assert.ok(BigInt(size) <= BigInt(answer.size));
  }
});

const pairs = [0, 1].map(() => generateKeyPairSync('ml-dsa-87'));
const signWith = ({ privateKey }) => async input => signRaw(null, input, privateKey);
const entry = text => [Buffer.from(text)];

// A log in memory. `calls` has the name of each operation of the last call.
function openLog() {
  const files = new Map(), log = { state: null, published: [], calls: [] };
  const step = (name, action) => async (...given) => { log.calls.push(name); return action(...given); };
  log.store = {
    read: step('read', () => log.state), readFile: step('readFile', path => files.get(path) ?? null),
    replace: step('replace', (previous, next) => {
      if ((log.state?.size ?? null) !== (previous?.size ?? null)) return false;
      log.state = next;
      return true;
    }),
    writeFile: step('writeFile', (path, bytes) => { files.set(path, bytes); return true; }),
    publish: step('publish', ({ size }) => { log.published.push(size); return true; }),
  };
  log.append = (entries, more = {}) => commitAppend(entries, { origin, publicKey: pairs[0].publicKey, sign: signWith(pairs[0]), clock: () => at, ...more }, log.store);
  return log;
}
const signing = (log, name, pair, before = () => {}) => async input => { log.calls.push(name); await before(); return signWith(pair)(input); };

test('the state is read once more after the last signature and before `publish`', async () => {
  for (const keys of [1, 2]) {
    const log = openLog();
    await log.append(entry('old'));
    log.calls.length = 0;
    const previousKey = keys === 2 ? { publicKey: pairs[1].publicKey, sign: signing(log, 'signPrevious', pairs[1]) } : undefined;
    const result = await log.append([], { sign: signing(log, 'sign', pairs[0]), previousKey });
    assert.equal(result.published, true);
    assert.deepEqual(log.calls.slice(-3 - keys), ['read', 'sign', ...(keys === 2 ? ['signPrevious'] : []), 'read', 'publish']);
  }
});

test('a signature that does not verify is an error also if a larger state is stored', async () => {
  for (const [sign, code] of [[async () => Buffer.alloc(4627), 'TLOG_COMMIT_SIGNATURE'], [async () => { throw new Error('signer'); }, 'TLOG_COMMIT_SIGNER']]) {
    const log = openLog();
    await log.append(entry('old'));
    let reads;
    await assert.rejects(log.append(entry('a'), { sign: async input => { await log.append(entry('b')); reads = log.calls.length; return sign(input); } }), { code, entries: 'COMMITTED', size: 2n });
    assert.equal(log.calls.length, reads);
    assert.deepEqual(log.published, [1n, 3n]);
  }
});

test('a caller gets no checkpoint and nothing is published if either signer is slower than another append', async () => {
  for (const slow of [0, 1]) {
    const log = openLog();
    await log.append(entry('old'));
    const before = [async () => {}, async () => {}];
    let larger;
    before[slow] = async () => { larger = await log.append(entry('b')); };
    const result = await log.append(entry('a'), { sign: signing(log, 'sign', pairs[0], before[0]),
      previousKey: { publicKey: pairs[1].publicKey, sign: signing(log, 'signPrevious', pairs[1], before[1]) } });
    assert.deepEqual({ ...result, root: null }, { size: 2n, root: null, checkpoint: null, published: false });
    assert.equal(larger.published, true);
    assert.deepEqual(log.published, [1n, 3n]);
  }
});

test('no error has the fault of the read after the signature', async () => {
  const log = openLog();
  await log.append(entry('old'));
  let signed = false;
  const { read } = log.store;
  log.store.read = async () => { if (signed) throw new Error('secret'); return read(); };
  await assert.rejects(log.append([], { sign: async input => { signed = true; return signWith(pairs[0])(input); } }), error => {
    assert.deepEqual({ ...error }, { code: 'TLOG_COMMIT_READ', entries: 'NOT_COMMITTED' });
    assert.equal(error.message, 'TLOG_COMMIT_READ');
    assert.equal('cause' in error, false);
    return true;
  });
  assert.deepEqual(log.published, [1n]);
});
