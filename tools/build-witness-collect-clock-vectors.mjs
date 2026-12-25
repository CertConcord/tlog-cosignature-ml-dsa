// Freeze calls of collectWitnessLines whose clock goes back, is too fast once or fails, and
// calls with a maxFutureSkew of 10 and 40 at each place that uses it.
// All signatures are ML-DSA-87, and the private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { emptyTreeHash } from '../reference/consistency.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { appendEntries } from '../reference/tlog-tiles.mjs';
import { runCase, sha } from '../reference/witness-collect-fixtures.mjs';

const at = 1700000100, late = at + 100, origin = 'log.example/clock', recordPrefixAscii = 'certconcord-', recordCount = 1;
const { root } = appendEntries({ size: 0n, root: emptyTreeHash }, [Buffer.from(`${recordPrefixAscii}0`)], new Map());
const vector = {
  schemaVersion: 1,
  scope: 'Collecting witness lines with a clock that goes back or fails, and with other limits for later times',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  at, recordPrefixAscii, recordCount,
  checkpoints: { one: { origin, size: String(recordCount), rootHex: root.toString('hex') } }, keys: {}, lines: {}, cases: [],
};
for (const [id, role, name, times] of [['log', 'log', origin, { log: at }], ['w1', 'witness', 'witness.example/w1', { w1: at, 'w1-late': late }],
  ['w2', 'witness', 'witness.example/w2', { w2: at, 'w2-late': late }]]) {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, publicKey);
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
  for (const [line, timestamp] of Object.entries(times)) {
    const stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(BigInt(timestamp));
    const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(recordCount), root, timestamp: BigInt(timestamp) }), { key: privateKey, context: Buffer.alloc(0) });
    vector.lines[line] = { key: id, checkpoint: 'one', timestamp, text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
  }
}

const entry = id => `witness ${id} <${id}> <url:${id}>`, ok = (line, extra = {}) => [{ status: 200, lines: [line], ...extra }], lost = [{ close: true }];
async function add(id, definition, expected, results) {
  const item = { id: 'witness-collect-clock-' + id, checkpoint: 'one', lines: ['log'], ...definition };
  const outcome = await runCase(vector, item);
  assert.equal(outcome.expected, expected, id);
  assert.deepEqual(outcome.witnesses?.map(({ result }) => result), results, id);
  assert.ok(outcome.clockReads <= item.clock.length, id);
  vector.cases.push({ ...item, ...outcome });
}

// Two witnesses, of which one is enough. The second one answers after the clock was read for
// the first one, so the reads are: start, first response, second response, final check.
const TIME = 'ADD_CHECKPOINT_RESPONSE_TIME', both = ['ADDED', 'ADDED'];
const two = (second, clock, maxFutureSkew = 10) => ({ policy: ['log <log>', entry('w1'), entry('w2'), 'group q any w1 w2', 'quorum q'], maxFutureSkew, clock,
  replies: { w1: ok('w1'), w2: ok(second, { afterClockReads: 2 }) } });
const from = offsets => offsets.map(offset => at + offset);
await add('steady', two('w2', from([0, 0, 0, 0])), 'QUORUM_MET', both);
await add('back-at-the-end-to-the-limit', two('w2', from([0, 0, 0, -10])), 'QUORUM_MET', both);
await add('back-at-the-end', two('w2', from([0, 0, 0, -11])), 'QUORUM_MET', both);
await add('back-after-the-start', two('w2', from([0, -11, -11, -11])), 'QUORUM_MET', both);
await add('back-for-the-second-witness', two('w2', from([0, 0, -11, 0])), 'QUORUM_MET', both);
await add('back-and-forward-again', two('w2', from([0, -11, -11, 0])), 'QUORUM_MET', both);

// The second witness answers with a line that is 100 seconds later.
await add('without-a-fast-reading', two('w2-late', from([0, 0, 0, 0])), 'QUORUM_MET', ['ADDED', TIME]);
await add('a-fast-reading', two('w2-late', from([0, 90, 0, 0])), 'QUORUM_MET', both);
await add('a-fast-reading-one-less', two('w2-late', from([0, 89, 0, 0])), 'QUORUM_MET', ['ADDED', TIME]);
await add('a-fast-first-reading', two('w2-late', from([90, 0, 0, 0])), 'QUORUM_MET', both);

const places = { 'at-the-start': 0, 'at-a-response': 2, 'at-the-end': 3 };
for (const [name, value, code] of [['error', 'throws', 'CASE_CLOCK'], ['negative', -1, 'WITNESS_COLLECT_CLOCK'], ['fraction', at + 0.5, 'WITNESS_COLLECT_CLOCK'],
  ['text', String(at), 'WITNESS_COLLECT_CLOCK'], ['no-value', null, 'WITNESS_COLLECT_CLOCK'], ['too-large', Number.MAX_SAFE_INTEGER + 1, 'WITNESS_COLLECT_CLOCK']])
  for (const [place, index] of Object.entries(places)) await add(`${name}-${place}`, two('w2', from([0, 0, 0, 0]).with(index, value)), code);
await add('time-zero', two('w2', [0, 0, 0, 0], at), 'QUORUM_MET', both);
await add('largest-time', two('w2', Array(4).fill(Number.MAX_SAFE_INTEGER)), 'QUORUM_MET', both);

// One witness. Its line of the later time is in the checkpoint or in the response.
const one = (lines, reply, clock, maxFutureSkew) => ({ policy: ['log <log>', entry('w1'), 'quorum w1'], lines, ...(lines.length > 1 ? { keepLines: true } : {}), maxFutureSkew,
  clock: from(clock), replies: { w1: reply } });
for (const skew of [10, 40]) {
  const limit = 100 - skew;
  await add(`held-line-at-the-limit-of-${skew}`, one(['log', 'w1-late'], [], [limit, limit], skew), 'QUORUM_MET', ['KEPT']);
  // The time at the end is late enough in the next case, so only the first check decides.
  await add(`held-line-after-the-limit-of-${skew}`, one(['log', 'w1-late'], lost, [limit - 1, limit], skew), 'QUORUM_MET', ['WITNESS_NETWORK']);
  await add(`received-line-at-the-limit-of-${skew}`, one(['log'], ok('w1-late'), [0, limit, limit], skew), 'QUORUM_MET', ['ADDED']);
  await add(`received-line-after-the-limit-of-${skew}`, one(['log'], ok('w1-late'), [0, limit - 1, limit], skew), 'QUORUM_NOT_MET', [TIME]);
  await add(`final-check-at-the-limit-of-${skew}`, one(['log', 'w1-late'], lost, [0, limit], skew), 'QUORUM_MET', ['WITNESS_NETWORK']);
  await add(`final-check-after-the-limit-of-${skew}`, one(['log', 'w1-late'], lost, [0, limit - 1], skew), 'QUORUM_NOT_MET', ['WITNESS_NETWORK']);
  await add(`log-line-at-the-limit-of-${skew}`, one(['log'], ok('w1'), [-skew, -skew, -skew], skew), 'QUORUM_MET', ['ADDED']);
  await add(`log-line-after-the-limit-of-${skew}`, one(['log'], ok('w1'), [-skew - 1], skew), 'TLOG_POLICY_LOG_SIGNATURE');
}

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/witness-collect-clock.json', import.meta.url), text);
console.log('witness-collect-clock vectors', vector.cases.length, sha(text), text.length);
