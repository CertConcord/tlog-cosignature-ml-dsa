import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { compareCheckpoints, verifyInconsistency } from './checkpoint-follow.mjs';
import { policyOf, sha, treeOf } from './checkpoint-follow-fixtures.mjs';
import { listen } from './witness-collect-fixtures.mjs';
import { compareWitnessViews } from './witness-views.mjs';
import { runViews, viewNote } from './witness-views-fixtures.mjs';
import { countingForCase } from './quorum-count-fixtures.mjs';
import { checkCountingDefault } from './superseded-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/witness-views.json')), { at } = vector;
const byID = id => vector.cases.find(item => item.id === 'witness-views-' + id);
const fields = ['expected', 'note', 'requests', 'tileReads', 'witnesses', 'evidence', 'unverified', 'newest'];

assert.equal(vector.cases.length, 61);
for (const item of vector.cases) test(item.id, async () => {
  const { value, outcome } = await runViews(vector, item);
  assert.deepEqual(outcome, Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]])));
  // Each item of evidence passes the check that uses no tiles.
  for (const { evidence } of value?.evidence ?? []) verifyInconsistency(evidence, policyOf(vector, item.policy, countingForCase(item.id)));
  await checkCountingDefault(item.id, outcome, async () => (await runViews(vector, item)).outcome);
});

test('the source vectors of the witness views are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest);
});

const { policy: lines, stored } = byID('newer-views'), policy = policyOf(vector, lines), storedNote = viewNote(vector, stored);
const settings = () => ({ prefixes: new Map([['w1', 'http://127.0.0.1:1/']]), clock: () => at, readTile: () => assert.fail('no tile is read'), signal: AbortSignal.abort() });

test('wrong settings are refused', async () => {
  const refused = (code, change) => assert.rejects(compareWitnessViews(storedNote, policy, { ...settings(), ...change }), { code });
  const url = 'http://127.0.0.1:1/', { prefixes } = settings();
  for (const change of [{ prefixes: undefined }, { prefixes: {} }, { prefixes: new Map() }, { prefixes: new Proxy(prefixes, {}) },
    { prefixes: new Map([['w4', url]]) }, { prefixes: new Map([['w1', url], ['any', url]]) }, { prefixes: new Map([['witness.example/w1', url]]) }, { prefixes: new Map([[Buffer.from('w4'), url]]) },
    { clock: at }, { readTile: undefined }, { signal: undefined }, { signal: {} }, { maxAge: -1 }, { maxFutureSkew: 0.5 }]) await refused('WITNESS_VIEWS_SETTINGS', change);
  for (const prefix of [undefined, 'w1', 'ftp://127.0.0.1/', 'http://user@127.0.0.1/', `${url}?a`, `${url}#a`]) await refused('MONITOR_HTTP_URL', { prefixes: new Map([['w1', prefix]]) });
  await assert.rejects(compareWitnessViews(storedNote, policy), { code: 'WITNESS_VIEWS_SETTINGS' });
  await assert.rejects(compareWitnessViews(storedNote, { ...policy }, settings()), { code: 'TLOG_POLICY' });
  await assert.rejects(compareWitnessViews(Buffer.from(storedNote), policy, settings()), { code: 'CHECKPOINT_ENCODING' });
});

const serveNote = async (note, use) => {
  const server = createServer((request, response) => { request.resume(); response.end(note); });
  await listen(server);
  try { return await use(new Map([['w1', `http://127.0.0.1:${server.address().port}`]])); } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
};
const received = viewNote(vector, byID('newer-views').servers.a);

test('the URL of a witness in the policy is not used', async () => {
  const requests = [], server = createServer((request, response) => { requests.push(request.url); request.resume(); response.end(received); });
  await listen(server);
  try {
    const url = `http://127.0.0.1:${server.address().port}/`, submission = policyOf(vector, lines.map(line => line.startsWith('witness ') ? `${line} ${url}submit` : line));
    const { result, witnesses } = await compareWitnessViews(storedNote, submission, { ...settings(), prefixes: new Map([['w1', `${url}monitor`]]),
      readTile: path => treeOf(vector, 'n5').read(path), signal: new AbortController().signal });
    assert.deepEqual([result, ...witnesses.map(witness => witness.result)], ['CONSISTENT', 'VALID', 'WITNESS_NO_PREFIX', 'WITNESS_NO_PREFIX']);
    assert.deepEqual(requests, [`/monitor/${sha('log.example/views')}/checkpoint`]);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});

test('a clock that fails is an error and not a result', async () => {
  for (const compareSignal of [undefined, AbortSignal.abort()]) for (const clock of [() => -1, () => undefined, () => { throw Object.assign(new Error('clock'), { code: 'CLOCK' }); }])
    await serveNote(received, prefixes => assert.rejects(compareWitnessViews(storedNote, policy, { ...settings(), prefixes, clock, compareSignal, readTile: () => null, signal: new AbortController().signal }), { code: 'WITNESS_VIEWS_CLOCK' }));
});

test('the tile reader learns which checkpoint the tile is for', async () => {
  const calls = [];
  const readTile = (...values) => { calls.push(values); return treeOf(vector, 'n5').read(values[0]); };
  await serveNote(received, async prefixes => {
    const { result, newest } = await compareWitnessViews(storedNote, policy, { ...settings(), prefixes, readTile, signal: new AbortController().signal });
    assert.deepEqual([result, newest.note], ['CONSISTENT', received]);
  });
  const root = Buffer.from(vector.checkpoints.n5.rootHex, 'hex');
  assert.deepEqual(calls, [['tile/0/000.p/5', { source: Buffer.from('w1'), size: 5n, root }]]);
  // The reader of compareCheckpoints still gets the path only.
  calls.length = 0;
  await compareCheckpoints(storedNote, received, policy, { at, readTile });
  assert.deepEqual(calls, [['tile/0/000.p/5']]);
});

test('compareCheckpoints reads checkpoints within the monitor limits', async () => {
  const side = byID('newer-views').servers.a, note = fill => viewNote(vector, { ...side, fill });
  const first = viewNote(vector, { ...stored, fill: 64 }), options = { at, readTile: path => treeOf(vector, 'n5').read(path) };
  const { result, stored: before, received: after } = await compareCheckpoints(first, note(63), policy, options);
  assert.deepEqual([result, before.policy, after.policy], ['NEWER', 'CHECKPOINT_SIGNATURE_LIMIT', 'CHECKPOINT_SIGNATURE_LIMIT']);
  const large = await compareCheckpoints(first, viewNote(vector, byID('view-over-the-policy-byte-limit').servers.a), policy, options);
  assert.deepEqual([large.result, large.received.policy], ['NEWER', 'CHECKPOINT_ENCODING']);
  await assert.rejects(compareCheckpoints(first, note(64), policy, options), { code: 'CHECKPOINT_SIGNATURE_LIMIT' });
  await assert.rejects(compareCheckpoints(viewNote(vector, { ...stored, fill: 65 }), note(0), policy, options), { code: 'CHECKPOINT_SIGNATURE_LIMIT' });
});
