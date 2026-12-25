import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { emptyTreeHash } from './consistency.mjs';
import { subtreeInput } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { expectedOf, runCase } from './tlog-commit-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-commit-repeat.json', import.meta.url))), { origin, at } = vector;
const signatures = new Map(Object.entries(vector.checkpoints).map(([id, { size, rootHex, timestamp, text }]) => {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [input.toString('hex'), { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input');

assert.equal(vector.cases.length, 36);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint)
    answer.checkpoint = Object.keys(vector.checkpoints).find(id => vector.checkpoints[id].text === answer.checkpoint);
  assert.deepEqual(outcome, { answers: item.answers, events: item.events });
  assert.equal(expectedOf(outcome), item.expected);
});

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const settings = { origin, publicKey, sign: async input => signRaw(null, input, privateKey), clock: () => at };
const entries = ['a', 'b'].map(text => Buffer.from(text));
const root = Buffer.alloc(32, 1);

// A log in memory. `faults` has what the next calls of `replace` with new entries do.
function openLog(...faults) {
  const files = new Map(), log = { state: null, writes: 0 };
  log.store = {
    read: async () => log.state, readFile: async path => files.get(path) ?? null,
    replace: async (previous, next) => {
      const fault = previous?.size === next.size ? undefined : faults.shift();
      if (fault === 'lost') throw new Error('store');
      if ((log.state?.size ?? null) !== (previous?.size ?? null)) return false;
      log.state = next;
      if (fault === 'written') throw new Error('store');
      return true;
    },
    writeFile: async (path, bytes) => { files.set(path, bytes); return true; },
    publish: async () => true,
  };
  return log;
}

test('a wrong form of the state to repeat from reaches no store', async () => {
  const store = Object.fromEntries(['read', 'readFile', 'replace', 'writeFile', 'publish'].map(name => [name, () => assert.fail(name)]));
  const wrong = [null, false, 1n, 'state', {}, new Proxy({ previous: null }, {}), ...[undefined, false, 5n, {}, { size: 5n }, { root }, { size: 5, root }, { size: -1n, root },
    { size: 1n << 64n, root }, { size: 5n, root: root.subarray(1) }, { size: 5n, root: root.toString('hex') }, { size: 0n, root },
    new Proxy({ size: 5n, root }, {}), { size: 5n, root: new Proxy(root, {}) }].map(previous => ({ previous }))];
  for (const repeat of wrong) await assert.rejects(commitAppend(entries, { ...settings, repeat }, store), error => {
    // The answer of the first call is still open, and there is no state to give.
    assert.deepEqual({ ...error }, { code: 'TLOG_COMMIT_SETTINGS', entries: 'UNKNOWN' });
    return true;
  });
});

test('a call that fails before the store keeps the answer open', async () => {
  const store = openLog().store, previous = { size: 5n, root }, repeat = { previous };
  for (const [given, change, code] of [[entries, { attempts: 0 }, 'TLOG_COMMIT_SETTINGS'], [entries, { origin: '' }, 'TLOG_COMMIT_SETTINGS'], [[], {}, 'TLOG_COMMIT_SETTINGS'], [['a'], {}, 'TLOG_TILES_ENTRIES']])
    await assert.rejects(commitAppend(given, { ...settings, ...change, repeat }, store), error => {
      assert.equal(error.entries, 'UNKNOWN');
      assert.equal(error.code, code);
      assert.deepEqual(error.previous, previous);
      return true;
    });
});

test('a caller repeats a call until its answer is known', async () => {
  for (const [expected, faults] of [[1, []], [2, ['lost']], [2, ['written']], [4, ['lost', 'lost', 'written']], [3, ['lost', 'written', 'lost']]]) {
    const log = openLog(...faults);
    let result, repeat, calls = 0;
    while (!result) {
      calls++;
      try { result = await commitAppend(entries, { ...settings, repeat }, log.store); }
      catch (error) {
        assert.equal(error.entries, 'UNKNOWN');
        repeat = { previous: error.previous };
      }
    }
    assert.equal(calls, expected);
    assert.deepEqual([result.size, log.state.size, result.published], [2n, 2n, true]);
  }
});

test('the state in the error is a copy and can be stored as text', async () => {
  const log = openLog();
  await commitAppend(entries, settings, log.store);
  const before = Buffer.from(log.state.root), replace = log.store.replace;
  log.store.replace = async previous => { previous.root.fill(0); throw new Error('store'); };
  const error = await commitAppend(entries, settings, log.store).then(assert.fail, value => value);
  assert.deepEqual(error.previous, { size: 2n, root: before });
  const kept = JSON.parse(JSON.stringify({ size: String(error.previous.size), root: error.previous.root.toString('hex') }));
  log.store.replace = replace;
  const previous = { size: BigInt(kept.size), root: Buffer.from(kept.root, 'hex') };
  assert.equal((await commitAppend(entries, { ...settings, repeat: { previous } }, log.store)).size, 4n);
});

test('a stored state of size zero is not the same as no state', async () => {
  const empty = { size: 0n, root: emptyTreeHash }, open = state => { const log = openLog(); log.state = state; return log; };
  // The first call started from no state, and another one has stored the empty tree since.
  assert.equal((await commitAppend(entries, { ...settings, repeat: { previous: null } }, open({ ...empty, files: [] }).store)).size, 2n);
  assert.equal((await commitAppend(entries, { ...settings, repeat: { previous: empty } }, open({ ...empty, files: [] }).store)).size, 2n);
  // A store that has lost its state has gone back.
  await assert.rejects(commitAppend(entries, { ...settings, repeat: { previous: empty } }, open(null).store), { code: 'TLOG_COMMIT_READ', entries: 'UNKNOWN' });
});
