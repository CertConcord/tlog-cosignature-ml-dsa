import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signRaw } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { subtreeInput } from './extension.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { expectedOf, runCase } from './tlog-commit-fixtures.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-commit-record.json', import.meta.url))), { origin, at } = vector;
const signatures = new Map(Object.entries(vector.checkpoints).map(([id, { size, rootHex, timestamp, text }]) => {
  const input = subtreeInput({ name: origin, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(timestamp) });
  return [input.toString('hex'), { id, signature: Buffer.from(text.trimEnd().split(' ').pop(), 'base64').subarray(12) }];
}));
const signer = input => signatures.get(input.toString('hex')) ?? assert.fail('unplanned signature input');

assert.equal(vector.cases.length, 24);
for (const item of vector.cases) test(item.id, async () => {
  const { outcome, files } = await runCase(vector, item, signer);
  for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint)
    answer.checkpoint = Object.keys(vector.checkpoints).find(id => vector.checkpoints[id].text === answer.checkpoint);
  assert.deepEqual(outcome, { answers: item.answers, events: item.events });
  assert.equal(expectedOf(outcome), item.expected);
  // How often the public files of the last size have the entries of call a.
  const text = Buffer.concat([...files].filter(([path]) => path.startsWith('tile/entries/')).sort((x, y) => x[1].length - y[1].length).slice(-1).map(([, bytes]) => bytes)).toString('latin1');
  const copies = text.split(`${vector.recordPrefixAscii}a-0`).length - 1;
  assert.ok(copies <= 1 || /-(without-a-record|goes-on)$/.test(item.id));
});

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
const settings = { origin, publicKey, sign: async input => signRaw(null, input, privateKey), clock: () => at };
const entry = text => [Buffer.from(text)];

// A log in memory. `gone.at` is the operation at which the process stops, before or after it.
function openLog() {
  const files = new Map(), log = { state: null, files, disk: {} };
  log.process = (stop = Infinity, after = false) => {
    let n = 0, halt;
    const gone = new Promise(resolve => { halt = resolve; }), never = new Promise(() => {});
    const step = action => async (...given) => {
      const own = n++;
      if (own > stop || own === stop && !after) { halt('stopped'); return never; }
      const result = action(...given);
      if (own === stop) { halt('stopped'); return never; }
      return result;
    };
    const store = {
      read: step(() => log.state), readFile: step(path => files.get(path) ?? null),
      replace: step((previous, next) => {
        if ((log.state?.size ?? null) !== (previous?.size ?? null)) return false;
        log.state = next;
        return true;
      }),
      writeFile: step((path, bytes) => { files.set(path, bytes); return true; }), publish: step(() => true),
    };
    const record = step(previous => { log.disk.previous = previous; return true; });
    const repeat = 'previous' in log.disk ? { previous: log.disk.previous } : undefined;
    return { append: (entries, rest = { record, repeat }) => Promise.race([gone, commitAppend(entries, { ...settings, ...rest }, store)]) };
  };
  log.other = text => log.process().append(entry(text), {});
  log.copies = () => files.get(`tile/entries/000.p/${log.state.size}`).toString('latin1').split('mine').length - 1;
  return log;
}

test('a process that stops at any operation and starts again adds its entries once', async () => {
  let stops = 0;
  for (let stop = 0; ; stop++) {
    let result;
    for (const after of [false, true]) for (const between of [false, true]) {
      const log = openLog();
      await log.other('old');
      result = await log.process(stop, after).append(entry('mine'));
      if (between) await log.other('other');
      if (result === 'stopped') {
        stops++;
        // The second process stops too, after its write if it makes one.
        await log.process(5, true).append(entry('mine'));
        await log.other('another');
        await log.process().append(entry('mine'));
      }
      await log.other('last');
      assert.equal(log.copies(), 1, `${stop} ${after} ${between}`);
    }
    if (result !== 'stopped') break;
  }
  assert.ok(stops >= 40);
});

test('a wrong form of `record` reaches no store', async () => {
  const store = Object.fromEntries(['read', 'readFile', 'replace', 'writeFile', 'publish'].map(name => [name, () => assert.fail(name)]));
  for (const record of [null, false, true, 'record', {}, []]) for (const repeat of [undefined, { previous: null }])
    await assert.rejects(commitAppend(entry('a'), { ...settings, record, repeat }, store), { code: 'TLOG_COMMIT_SETTINGS', entries: repeat ? 'UNKNOWN' : 'NOT_COMMITTED' });
});

test('the state is written after the promise of `record` has the value true', async () => {
  const log = openLog(), seen = [];
  await log.other('old');
  const { size, root } = log.state;
  const store = { read: async () => log.state, readFile: async path => log.files.get(path) ?? null, writeFile: async () => true, publish: async () => true,
    replace: async (previous, next) => { if (next.size !== previous.size) { seen.push('replace'); assert.deepEqual(previous, { size, root }); } log.state = next; return true; } };
  await commitAppend(entry('a'), { ...settings, record: async previous => {
    assert.deepEqual(previous, { size, root });
    // The call does not use the copy that it gave away.
    previous.root.fill(0);
    previous.size = 9n;
    await new Promise(resolve => setTimeout(resolve, 20));
    seen.push('recorded');
    return true;
  } }, store);
  assert.deepEqual(seen, ['recorded', 'replace']);
});

test('no error has the fault of `record`', async () => {
  const log = openLog(), secret = new Error('secret');
  await log.other('old');
  const store = { read: async () => log.state, readFile: async path => log.files.get(path) ?? null, replace: () => assert.fail('replace'), writeFile: () => assert.fail('writeFile'), publish: () => assert.fail('publish') };
  for (const record of [() => { throw secret; }, async () => { throw secret; }, async () => 'yes', () => ({}), () => undefined])
    await assert.rejects(commitAppend(entry('a'), { ...settings, record }, store), error => {
      assert.deepEqual({ ...error }, { code: 'TLOG_COMMIT_RECORD', entries: 'NOT_COMMITTED' });
      assert.equal(error.message, 'TLOG_COMMIT_RECORD');
      assert.equal('cause' in error, false);
      return true;
    });
});
