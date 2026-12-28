// The comparison of compareWitnessViews: the number of pairs, the turns that other work gets,
// and the signal that ends it. The keys and signatures are made in memory.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';
import test, { mock } from 'node:test';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { buildTree } from './checkpoint-follow-fixtures.mjs';
import { verifyInconsistency } from './checkpoint-follow.mjs';
import { mlDsa87KeyID, subtreeInput } from './extension.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { listen } from './witness-collect-fixtures.mjs';
import { compareWitnessViews } from './witness-views.mjs';

const at = 1700000100, origin = 'log.example/views-compare', prefix = 'certconcord-views-compare-';
const log = generateKeyPairSync('ml-dsa-87'), witnesses = Array.from({ length: 8 }, () => generateKeyPairSync('ml-dsa-87'));
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(BigInt(at));

// 'n5' has the first 5 entries, and 'b5' has another entry 0.
const trees = new Map();
function treeOf(id) {
  const size = id.slice(1), changed = id[0] === 'b' ? { 0: 'other' } : {};
  if (!trees.has(id)) trees.set(id, { size: BigInt(size), ...buildTree(prefix, { kind: 'records', size, changed }) });
  return trees.get(id);
}
function lineOf(id, name, pair, keyID) {
  const { size, root } = treeOf(id), input = subtreeInput({ name, origin, start: 0n, end: size, root, timestamp: BigInt(at) });
  return `\u2014 ${name} ${Buffer.concat([keyID(name, pair.publicKey), stamp, sign(null, input, { key: pair.privateKey, context: Buffer.alloc(0) })]).toString('base64')}\n`;
}
const nameOf = index => `witness.example/${index}`;
const noteOf = (id, index) => `${origin}\n${treeOf(id).size}\n${treeOf(id).root.toString('base64')}\n\n${lineOf(id, origin, log, mlDsa87C2spKeyID)}${index === undefined ? '' : lineOf(id, nameOf(index), witnesses[index], mlDsa87KeyID)}`;

// Witness i serves the checkpoint `views[i]`, or does not answer if it is null. `bad` lists
// the checkpoints whose tiles are damaged. `onRead` is called with the checkpoint of each tile and the settings.
async function compare(stored, views, { bad = [], onRead = () => {}, onRequest = () => {}, change = {} } = {}) {
  const notes = views.map((id, index) => id && noteOf(id, index)), reads = [];
  const policy = parseTlogPolicy(Buffer.from(`log ${mlDsa87C2spVerifierKey(origin, log.publicKey)}\n${views.map((_, index) => `witness w${index} ${mlDsa87WitnessVerifierKey(nameOf(index), witnesses[index].publicKey)}\n`).join('')}quorum none\n`));
  const server = createServer((request, response) => {
    const index = Number(/^\/(\d+)\//.exec(request.url)[1]);
    onRequest(index);
    if (notes[index]) response.end(notes[index]);
  });
  await listen(server);
  const idOf = source => source === null ? stored : views[Number(source.toString().slice(1))];
  const readTile = async (path, { source }) => {
    const id = idOf(source), bytes = Buffer.from(treeOf(id).read(path));
    reads.push(`${id} ${path}`);
    await onRead(id, settings);
    if (bad.includes(id)) bytes[0] ^= 1;
    return bytes;
  };
  const settings = { prefixes: new Map(views.map((_, index) => [`w${index}`, `http://127.0.0.1:${server.address().port}/${index}`])), clock: () => at, readTile, signal: new AbortController().signal, ...change };
  try {
    const result = await compareWitnessViews(noteOf(stored), policy, settings);
    for (const { evidence } of result.evidence) verifyInconsistency(evidence, policy);
    return { ...result, settings, reads, forks: result.evidence.map(({ sources }) => sources.map(idOf).join(' ')),
      views: result.witnesses.map(item => item.result), left: Object.fromEntries(result.unverified.map(({ source, code }) => [idOf(source), code])) };
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}
const idsOf = count => Array.from({ length: count }, (_, i) => `n${i + 2}`);

for (const count of [2, 3, 9]) test(`${count} checkpoints: all pairs with damaged tiles, neighbours with good ones`, async () => {
  // Node calls setImmediate for the requests too, so the count starts at the first tile.
  const [stored, ...views] = idsOf(count), turns = mock.method(globalThis, 'setImmediate');
  let first;
  const onRead = () => { if (first) turns.mock.resetCalls(); first = false; };
  try {
    first = true;
    const bad = await compare(stored, views, { bad: views, onRead });
    assert.deepEqual([bad.result, turns.mock.callCount(), bad.reads.length], ['INCOMPLETE', count * (count - 1) / 2, views.length]);
    assert.deepEqual(bad.left, Object.fromEntries(views.map(id => [id, 'TLOG_TILES_ROOT'])));
    first = true;
    const good = await compare(stored, views, { onRead });
    assert.deepEqual([good.result, turns.mock.callCount(), good.reads.length], ['CONSISTENT', count - 1, views.length]);
  } finally { turns.mock.restore(); }
});

test('several roots of one size: each is compared with each of the next size', async () => {
  for (const [views, pairs] of [[['n5', 'b5', 'n7'], 1 * 2 + 2 * 1], [['b3', 'n5', 'b5', 'n7', 'b7'], 2 * 2 + 2 * 2]]) {
    const turns = mock.method(globalThis, 'setImmediate');
    let first = true;
    try {
      const { result, left } = await compare('n3', views, { onRead: () => { if (first) turns.mock.resetCalls(); first = false; } });
      assert.deepEqual([result, left, turns.mock.callCount()], ['INCONSISTENT', {}, pairs]);
    } finally { turns.mock.restore(); }
  }
});

test('a timer of the caller runs while the checkpoints are compared', async () => {
  let fired = false, started = false;
  const seen = [];
  await compare('n2', ['n3', 'n4', 'n5', 'n6'], { onRead: () => {
    seen.push(fired);
    if (started) return;
    started = true;
    setTimeout(() => { fired = true; }, 1);
    for (const end = performance.now() + 5; performance.now() < end;);
  } });
  assert.deepEqual([seen.length, seen[0], seen.at(-1)], [4, false, true]);
});

test('the signal of the requests does not end the comparison', async () => {
  // The third witness does not answer. The fork is in the second pair.
  const abort = new AbortController();
  let answers = 0;
  const clock = () => { if (++answers === 2) setImmediate(() => abort.abort()); return at; };
  const { result, views, forks, left } = await compare('n3', ['n5', 'b6', null], { change: { clock, signal: abort.signal } });
  assert.deepEqual([result, views, forks, left], ['INCONSISTENT', ['VALID', 'VALID', 'WITNESS_ABORTED'], ['n5 b6'], {}]);
});

test('compareSignal that is aborted at the start: nothing is compared', async () => {
  const change = { compareSignal: AbortSignal.abort() };
  const fork = await compare('n3', ['b5', 'n6'], { change });
  assert.deepEqual([fork.result, fork.views, fork.reads, fork.newest], ['INCOMPLETE', ['VALID', 'VALID'], [], null]);
  assert.deepEqual(fork.left, { n3: 'WITNESS_ABORTED', b5: 'WITNESS_ABORTED', n6: 'WITNESS_ABORTED' });
  // Two roots of one size need no comparison of tiles.
  const same = await compare('n5', ['b5', 'n6'], { change });
  assert.deepEqual([same.result, same.forks, same.reads], ['INCONSISTENT', ['n5 b5'], []]);
  assert.deepEqual(same.left, { n5: 'WITNESS_ABORTED', b5: 'WITNESS_ABORTED', n6: 'WITNESS_ABORTED' });
  // If there is no pair, nothing is left out.
  const one = await compare('n5', ['n5'], { change });
  assert.deepEqual([one.result, one.left, one.newest.size], ['CONSISTENT', {}, 5n]);
});

test('compareSignal does not end the requests', async () => {
  const abort = new AbortController();
  const { result, views, reads } = await compare('n3', ['n5', 'n6'], { onRequest: () => abort.abort(), change: { compareSignal: abort.signal } });
  assert.deepEqual([result, views, reads], ['INCOMPLETE', ['VALID', 'VALID'], []]);
});

// The signal fires while a tile of the named checkpoint is read. That pair is still compared.
const during = (id, abort = new AbortController()) => ({ onRead: async read => {
  if (read !== id) return;
  abort.abort();
  await new Promise(resolve => setTimeout(resolve, 1));
}, change: { compareSignal: abort.signal } });

test('compareSignal that fires between two pairs', async () => {
  const plain = await compare('n3', ['b5', 'n6', 'n7']), fork = await compare('n3', ['b5', 'n6', 'n7'], during('b5'));
  assert.deepEqual([plain.result, plain.forks, plain.left], ['INCONSISTENT', ['n3 b5', 'b5 n6'], {}]);
  assert.deepEqual([fork.result, fork.forks, fork.left], ['INCONSISTENT', ['n3 b5'], { b5: 'WITNESS_ABORTED', n6: 'WITNESS_ABORTED', n7: 'WITNESS_ABORTED' }]);
  assert.deepEqual(fork.evidence[0].evidence.computedRoot, plain.evidence[0].evidence.computedRoot);
  assert.deepEqual(fork.evidence[0].evidence.proof, plain.evidence[0].evidence.proof);
  const good = await compare('n3', ['n5', 'n6'], during('n5'));
  assert.deepEqual([good.result, good.reads.length, good.left, good.newest], ['INCOMPLETE', 1, { n5: 'WITNESS_ABORTED', n6: 'WITNESS_ABORTED' }, null]);
  // The damaged checkpoint keeps its code, and the smaller one is not finished.
  const bad = await compare('n3', ['n5', 'n6'], { ...during('n5'), bad: ['n5'] });
  assert.deepEqual([bad.result, bad.left], ['INCOMPLETE', { n3: 'WITNESS_ABORTED', n5: 'TLOG_TILES_ROOT', n6: 'WITNESS_ABORTED' }]);
});

test('compareSignal that fires between two roots of one size', async () => {
  const plain = await compare('n3', ['n5', 'b5']), { result, forks, reads, left } = await compare('n3', ['n5', 'b5'], during('n5'));
  assert.deepEqual([plain.forks, plain.reads.length, plain.left], [['n5 b5', 'n3 b5'], 2, {}]);
  assert.deepEqual([result, forks, reads.length], ['INCONSISTENT', ['n5 b5'], 1]);
  assert.deepEqual(left, { n3: 'WITNESS_ABORTED', n5: 'WITNESS_ABORTED', b5: 'WITNESS_ABORTED' });
});

test('compareSignal that fires in the last pair changes nothing', async () => {
  const { result, left, newest } = await compare('n3', ['n5', 'n6'], during('n6'));
  assert.deepEqual([result, left, newest.size], ['CONSISTENT', {}, 6n]);
});

test('compareSignal is an AbortSignal or is not given', async () => {
  let requests = 0;
  for (const compareSignal of [null, {}, new AbortController(), 'signal', true])
    await assert.rejects(compare('n3', ['n5'], { change: { compareSignal }, onRequest: () => { requests++; } }), { code: 'WITNESS_VIEWS_SETTINGS' });
  assert.equal(requests, 0);
  assert.equal((await compare('n3', ['n5'], { change: { compareSignal: undefined } })).result, 'CONSISTENT');
});

test('a change of the settings during the comparison has no effect', async () => {
  let changes = 0;
  const { result, views, newest } = await compare('n3', ['n5', 'n6'], { onRead: (id, settings) => {
    settings.prefixes.clear();
    Object.assign(settings, { maxFutureSkew: -1, maxAge: -1, compareSignal: AbortSignal.abort(), clock: () => assert.fail('another clock'), readTile: () => assert.fail('another reader') });
    changes++;
  } });
  assert.deepEqual([result, views, newest.size, newest.policy, changes], ['CONSISTENT', ['VALID', 'VALID'], 6n, 'MET', 2]);
});
