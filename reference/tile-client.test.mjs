import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test from 'node:test';
import { inputOf, runCase } from './tile-client-fixtures.mjs';
import { createTileReader } from './tile-client.mjs';
import { removablePartialFiles } from './tlog-tiles.mjs';
import { listen } from './witness-collect-fixtures.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const vector = read('tile-client'), paths = read('tlog-removable-files-paths');

assert.equal(vector.cases.length, 109);
for (const item of vector.cases) test(item.id, async () => {
  const { id, ...rest } = item, input = inputOf(item);
  assert.deepEqual({ ...input, ...await runCase(vector, input) }, rest);
});

assert.equal(paths.cases.length, 3);
for (const { id, size, paths: list, removable } of paths.cases) test(id, () => {
  assert.deepEqual(removablePartialFiles(BigInt(size), list), removable);
});

test('a removal of partial files does not change what a function finds', () => {
  const cases = new Map(vector.cases.map(item => [item.id, item])), pairs = [...cases.keys()].filter(id => cases.has(id + '-nothing-removed'));
  assert.equal(pairs.length, 6);
  for (const id of pairs) {
    const item = cases.get(id), kept = cases.get(id + '-nothing-removed');
    assert.deepEqual([item.expected, item.result], [kept.expected, kept.result]);
    // Each partial file is asked for once and then its full file once, and nothing else.
    assert.deepEqual(item.requests, kept.requests.flatMap(line => [line, line.replace(/\.p\/.*/, '')]));
  }
});

test('the prefix is text and the signal is an AbortSignal', () => {
  const prefix = 'https://log.example/a', { signal } = new AbortController();
  for (const [value, settings] of [[prefix], [prefix, {}], [prefix, { signal: null }], [prefix, { signal: { aborted: false } }], [new URL(prefix), { signal }], [undefined, { signal }]])
    assert.throws(() => createTileReader(value, settings), { code: 'TILE_READER_SETTINGS' });
});

test('nothing is kept, and reads at the same time do not affect each other', async () => {
  const requests = [], hold = Promise.withResolvers();
  const server = createServer(async (request, response) => {
    requests.push(request.url);
    if (request.url === '/tile/0/001') await hold.promise;
    if (request.url.endsWith('.p/2')) return response.writeHead(404).end();
    response.end(Buffer.alloc(8192, request.url.endsWith('1') ? 1 : 2));
  });
  await listen(server);
  try {
    const reader = createTileReader(`http://127.0.0.1:${server.address().port}`, { signal: AbortSignal.timeout(20000) });
    assert(Object.isFrozen(reader));
    const { readTile } = reader, held = readTile('tile/0/001.p/2');
    assert.deepEqual(await readTile('tile/0/002.p/2'), Buffer.alloc(64, 2));
    assert.deepEqual(await readTile('tile/0/002.p/2'), Buffer.alloc(64, 2));
    hold.resolve();
    assert.deepEqual(await held, Buffer.alloc(64, 1));
    assert.deepEqual(requests.filter(url => url.includes('002')), ['/tile/0/002.p/2', '/tile/0/002', '/tile/0/002.p/2', '/tile/0/002']);
  } finally { server.closeAllConnections(); server.close(); }
});
