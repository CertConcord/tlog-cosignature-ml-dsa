import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { noteOf, sha, treeOf } from './checkpoint-follow-fixtures.mjs';
import { collectSubtreeSignatures, verifySubtreeSignatures } from './subtree-collect.mjs';
import { checkOffline, offlineInputs, policyOf, runCollect } from './subtree-collect-fixtures.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { listen } from './witness-collect-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/subtree-collect.json')), { at } = vector;
const byID = id => [...vector.cases, ...vector.offlineCases].find(item => item.id === 'subtree-collect-' + id);
const pick = (item, fields) => Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));

assert.deepEqual([vector.cases.length, vector.offlineCases.length], [52, 17]);
for (const item of vector.cases) test(item.id, async () => {
  const { value, outcome } = await runCollect(vector, item);
  assert.deepEqual(outcome, pick(item, ['expected', 'path', 'requests', 'tileReads', 'rootHex', 'quorumMet', 'quorumNone', 'signatures', 'witnesses']));
  await checkCountingDefault(item.id, outcome, async () => (await runCollect(vector, item)).outcome);
  if (!value) return;
  // The offline check accepts what was collected and gives the same quorum.
  const counting = countingForCase(item.id);
  const verified = verifySubtreeSignatures(value.subtree, value.signatures, policyOf(vector, item.policy, undefined, counting));
  const { signatures, quorumMet, quorumNone, notListed } = removeCountMarker(verified, counting);
  assert.deepEqual([signatures.map(({ keyIDHex }) => keyIDHex), quorumMet, quorumNone, notListed], [value.signatures.map(({ keyIDHex }) => keyIDHex), value.quorumMet, value.quorumNone, []]);
});
for (const item of vector.offlineCases) test(item.id, async () => {
  const replay = () => checkOffline(vector, item);
  const expected = pick(item, ['expected', 'keyIDHex', 'quorumMet', 'quorumNone', 'counted', 'notListed']);
  assert.deepEqual(await replay(), expected);
  await checkCountingDefault(item.id, expected, replay);
});

test('the source vectors of the subtree collection are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest);
});

const { note: side, policy: lines } = byID('whole-tree-has-an-empty-proof'), note = noteOf(vector, side), policy = policyOf(vector, lines);
const settings = () => ({ start: 8n, end: 13n, clock: () => at, readTile: path => treeOf(vector, 'n13').read(path), signal: new AbortController().signal });

test('wrong settings of the collection are refused', async () => {
  for (const change of [{ clock: at }, { readTile: undefined }, { signal: undefined }, { signal: {} }, { maxFutureSkew: -1 }, { maxFutureSkew: 0.5 }])
    await assert.rejects(collectSubtreeSignatures(note, policy, { ...settings(), ...change }), { code: 'SUBTREE_COLLECT_SETTINGS' });
  await assert.rejects(collectSubtreeSignatures(note, policy), { code: 'SUBTREE_COLLECT_SETTINGS' });
  await assert.rejects(collectSubtreeSignatures(note, { ...policy }, settings()), { code: 'TLOG_POLICY' });
  for (const change of [{ start: 8 }, { end: '13' }, { start: undefined }])
    await assert.rejects(collectSubtreeSignatures(note, policy, { ...settings(), ...change }), { code: 'TLOG_TILES_RANGE' });
});

test('a clock that fails during the collection is an error and not a record', async () => {
  for (const bad of [() => -1, () => undefined, () => { throw new Error('clock'); }]) {
    await assert.rejects(collectSubtreeSignatures(note, policy, { ...settings(), clock: bad }), { code: 'SUBTREE_COLLECT_CLOCK' });
    let reads = 0;
    await assert.rejects(collectSubtreeSignatures(note, policy, { ...settings(), clock: () => reads++ ? bad() : at }), { code: 'SUBTREE_COLLECT_CLOCK' });
  }
});

test('faults of the range, the tiles and the proof come before any request', async () => {
  let requests = 0;
  const server = createServer((request, response) => { requests++; request.resume(); response.writeHead(500).end(); });
  await listen(server);
  try {
    const address = () => `http://127.0.0.1:${server.address().port}`;
    for (const id of ['range-is-not-aligned', 'range-ends-after-the-checkpoint', 'proof-of-64-hashes', 'tile-flip']) {
      const item = byID(id), { checkpoint } = item.note;
      const readTile = path => { const bytes = Buffer.from(treeOf(vector, checkpoint).read(path)); if (item.tile) bytes[0] ^= 1; return bytes; };
      await assert.rejects(collectSubtreeSignatures(noteOf(vector, item.note), policyOf(vector, item.policy, address),
        { ...settings(), start: BigInt(item.start), end: BigInt(item.end), readTile }), { code: item.expected });
    }
    // A request that was sent by mistake needs time to arrive.
    await new Promise(resolve => setTimeout(resolve, 200));
    assert.equal(requests, 0);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});

test('the offline check refuses inputs of the wrong form', () => {
  const item = byID('offline-quorum-met'), [subtree, signatures] = offlineInputs(vector, item), reader = policyOf(vector, item.policy);
  const refused = (code, tree, list) => assert.throws(() => verifySubtreeSignatures(tree, list, reader), { code });
  for (const tree of [undefined, null, new Proxy(subtree, {}), { ...subtree, start: 8 }, { ...subtree, end: '13' }, { ...subtree, root: subtree.root.subarray(1) }, { ...subtree, root: subtree.root.toString('hex') }])
    refused('SUBTREE_SIGNATURES_INPUT', tree, signatures);
  const [first] = signatures;
  for (const list of [undefined, {}, new Proxy(signatures, {}), [null], [new Proxy(first, {})], [{ ...first, keyName: undefined }], [{ ...first, keyIDHex: first.keyIDHex + '0' }], Array(1)])
    refused('SUBTREE_SIGNATURES_INPUT', subtree, list);
  refused('SUBTREE_SIGNATURES_ORIGIN', { ...subtree, origin: undefined }, signatures);
  refused('SUBTREE_SIGNATURE', subtree, [{ ...first, signature: first.signature.toString('base64') }]);
  const many = count => Array.from({ length: count }, (_, i) => ({ ...first, keyName: `witness.example/other${i}` }));
  assert.equal(verifySubtreeSignatures(subtree, many(64), reader).notListed.length, 64);
  refused('SUBTREE_SIGNATURES_LIMIT', subtree, many(65));
  assert.throws(() => verifySubtreeSignatures(subtree, signatures, { ...reader }), { code: 'TLOG_POLICY' });
});
