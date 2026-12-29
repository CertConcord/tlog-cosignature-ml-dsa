import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { buildLog, changes, check, damage, emptyRoot, runCase } from './tlog-files-fixtures.mjs';
import { checkLogFiles } from './tlog-files.mjs';
import { entriesFromTiles, inTile, requiredEntryFiles } from './tlog-tiles.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/tlog-files.json', import.meta.url)));
for (const { id, ...item } of vector.cases) test(id, async () => {
  const { size, rootHex, faults, ...expected } = item;
  assert.deepEqual(await runCase(item), expected);
});

const bundleOf = path => path.replace('tile/0/', 'tile/entries/');
const text = findings => findings.map(({ path, status }) => `${status} ${path}`).sort();

test('one or two damaged files are named, except a bundle with its own tile', async () => {
  for (const size of [1, 256, 257, 600]) {
    const { tree, files } = buildLog(size), paths = [...files.keys()], kinds = ['missing', 'last-bit', 'one-byte-short'];
    const single = paths.flatMap(path => Object.keys(changes).map(change => [{ path, change }]));
    const pairs = paths.flatMap((path, i) => paths.slice(i + 1).flatMap(other => kinds.flatMap(change => kinds.map(second => [{ path, change }, { path: other, change: second }]))));
    for (const faults of [...single, ...pairs]) {
      const { findings } = await check(tree, damage(files, faults)), changed = new Map(faults.map(({ path, change }) => [path, change]));
      const open = paths.find(path => path.startsWith('tile/0/') && changed.has(path) && changed.has(bundleOf(path)));
      // Without the last tile and its bundle nothing gives the root.
      const unproven = open === undefined ? [] : open.includes('.p/') ? paths : [bundleOf(open)];
      const statusOf = (path, change) => change === 'missing' ? 'MISSING' : unproven.includes(path) && [undefined, 'last-bit'].includes(change) ? 'UNDETERMINED' : 'WRONG';
      const wanted = [...new Set([...changed.keys(), ...unproven])].map(path => ({ path, status: statusOf(path, changed.get(path)) }));
      assert.deepEqual(text(findings), text(wanted), JSON.stringify([size, faults]));
      for (const { path, bytes } of findings) {
        if (path.startsWith('tile/entries/') || open !== undefined) assert.equal(bytes, null);
        else assert.deepEqual(bytes, files.get(path));
      }
    }
  }
});

test('any number of damaged files: no good file is called wrong, and no wrong bytes are given', async () => {
  let seed = 20261227;
  const random = limit => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor(seed / 4294967296 * limit); };
  const kinds = Object.keys(changes), seen = { GOOD: 0, FAULTY: 0 };
  for (let run = 0; run < 250; run++) {
    const { tree, files } = buildLog([256, 257, 511, 600, 1500][random(5)]), paths = [...files.keys()];
    const faults = [...new Set(Array.from({ length: random(7) }, () => paths[random(paths.length)]))].map(path => ({ path, change: kinds[random(kinds.length)] }));
    const now = damage(files, faults), { result, findings, ...count } = await check(tree, now);
    let readable = true;
    const { tiles, bundles } = requiredEntryFiles(tree.size, 0n, tree.size), wanted = [...tiles, ...bundles].map(({ path }) => path);
    try { entriesFromTiles(tree, 0n, tree.size, new Map(wanted.filter(path => now.get(path) !== null).map(path => [path, now.get(path)]))); } catch { readable = false; }
    assert.equal(result, readable ? 'GOOD' : 'FAULTY');
    assert.equal(readable, faults.length === 0);
    assert.equal(count.files, wanted.length);
    const damaged = new Map(faults.map(({ path, change }) => [path, change]));
    for (const { path, status, bytes } of findings) {
      assert.equal(status === 'MISSING', damaged.get(path) === 'missing');
      if (status === 'WRONG') assert.ok(damaged.has(path));
      if (bytes !== null) assert.deepEqual(bytes, files.get(path));
    }
    for (const path of damaged.keys()) assert.ok(findings.some(finding => finding.path === path));
    seen[result]++;
  }
  assert.ok(seen.GOOD > 10 && seen.FAULTY > 100);
});

test('the given tiles repair a log that has its entries', async () => {
  for (const size of [600, 65537]) {
    const { tree, files } = buildLog(size), now = damage(files, ['tile/0/', 'tile/1/', 'tile/2/'].map(path => ({ path, change: 'missing' })));
    const { findings, reads } = await check(tree, now);
    for (const { path, bytes } of findings) now.set(path, bytes);
    assert.deepEqual(now, files);
    assert.equal((await check(tree, now)).result, 'GOOD');
    // Lower tiles are read again for each lost level above them.
    assert.ok(Math.max(...reads.values()) <= 8);
  }
});

test('a good log is read once, and no file without a use is read', async () => {
  for (const size of [0, 1, 256, 600, 65537]) {
    const { tree, files } = buildLog(size), { reads, result } = await check(tree, files);
    assert.equal(result, 'GOOD');
    assert.deepEqual([...reads.keys()].sort(), [...files.keys()].sort());
    assert.ok([...reads.values()].every(count => count === 1));
  }
});

test('a bundle is read once for its tile and once for itself', async () => {
  const { tree, files } = buildLog(600);
  for (const place of ['001', '002.p/88']) {
    const { reads } = await check(tree, damage(files, ['0', 'entries'].map(folder => ({ path: `tile/${folder}/${place}`, change: 'last-bit' }))));
    assert.equal(reads.get(`tile/entries/${place}`), 2);
  }
});

test('the largest tree has a partial tile at each of eight levels', async () => {
  // All entries are the same, so all full tiles of a level are too.
  const size = (1n << 64n) - 1n, empty = Buffer.from('6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d', 'hex'), tiles = [];
  for (let level = 0, hash = empty; level < 8; level++) {
    tiles.push(Buffer.concat(Array.from({ length: 256 }, () => hash)));
    hash = inTile(tiles[level], 0, 256);
  }
  // The root of 2^64 - 1 equal entries: complete ranges of 2^63, 2^62, ... 1 entries.
  const ranges = tiles.flatMap(tile => [1, 2, 4, 8, 16, 32, 64, 128].map(count => inTile(tile, 0, count)));
  const root = ranges.reduce((right, left) => inTile(Buffer.concat([left, right]), 0, 2));
  for (const change of ['missing', 'last-bit']) for (const lost of [7, 0]) {
    const control = new AbortController(), findings = [];
    let reads = 0;
    const readFile = path => {
      // 2,040 reads are enough for one candidate of each partial tile.
      if (++reads > 2100) control.abort();
      const [, folder, width] = /^tile\/([a-z0-9]+)\/.*?(?:\.p\/(\d+))?$/.exec(path);
      if (folder === 'entries') return Buffer.alloc(2 * Number(width ?? 256));
      const bytes = tiles[folder].subarray(0, 32 * Number(width ?? 256));
      return Number(folder) === lost && width !== undefined ? changes[change](bytes) : bytes;
    };
    await assert.rejects(checkLogFiles({ size, root }, { readFile, onFinding: finding => { findings.push(finding); } }, { signal: control.signal }), { code: 'TLOG_FILES_ABORTED' });
    // The report starts at the top level, and the check of what is below it does not end.
    assert.deepEqual(findings, lost === 0 ? [] : [{ path: 'tile/7/000.p/255', status: change === 'missing' ? 'MISSING' : 'WRONG', bytes: tiles[7].subarray(0, 32 * 255), start: 0n, end: 255n << 56n }]);
  }
});

test('an ended check gives no result', async () => {
  const { tree, files } = buildLog(600), ended = AbortSignal.abort();
  let reads = 0;
  const readFile = path => { reads++; return files.get(path); }, onFinding = () => {};
  await assert.rejects(checkLogFiles(tree, { readFile, onFinding }, { signal: ended }), { code: 'TLOG_FILES_ABORTED' });
  assert.equal(reads, 0);
  for (let last = 1; last < 7; last++) {
    const control = new AbortController();
    reads = 0;
    const store = { onFinding, readFile: path => { const bytes = readFile(path); if (reads === last) control.abort(); return bytes; } };
    await assert.rejects(checkLogFiles(tree, store, { signal: control.signal }), { code: 'TLOG_FILES_ABORTED' });
    assert.equal(reads, last);
  }
  // An abort after the last read changes nothing: all files have been checked.
  const control = new AbortController();
  reads = 0;
  const store = { onFinding, readFile: path => { const bytes = readFile(path); if (reads === 7) control.abort(); return bytes; } };
  assert.equal((await checkLogFiles(tree, store, { signal: control.signal })).result, 'GOOD');
});

test('other work runs between two files', async () => {
  const { tree, files } = buildLog(1500);
  let turns = 0, running = true;
  const count = () => { turns++; if (running) setImmediate(count); };
  setImmediate(count);
  await check(tree, files);
  running = false;
  assert.ok(turns >= files.size - 1, String(turns));
});

test('each finding is awaited, and changes to it have no effect', async () => {
  const { tree, files } = buildLog(600), faults = ['tile/1/', 'tile/0/'].map(path => ({ path, change: 'missing' }));
  const now = damage(files, faults), plain = await check(tree, now), paths = [];
  let busy = false;
  const result = await checkLogFiles(tree, {
    readFile: path => { assert.equal(busy, false); return now.get(path); },
    async onFinding(finding) {
      assert.equal(busy, false);
      busy = true;
      paths.push(finding.path);
      finding.bytes?.fill(0);
      await new Promise(resolve => setImmediate(resolve));
      busy = false;
    },
  });
  assert.deepEqual(paths, plain.findings.map(({ path }) => path));
  assert.deepEqual(result, { result: 'FAULTY', files: 7, missing: 4, wrong: 0, undetermined: 0 });
});

test('values of readFile', async () => {
  const { tree, files } = buildLog(600), onFinding = () => {}, path = 'tile/0/001';
  const read = value => checkLogFiles(tree, { onFinding, readFile: asked => asked === path ? value(files.get(asked)) : files.get(asked) });
  let ran = 0;
  const trap = new Proxy(files.get(path), { get(target, name) { ran++; return target[name]; } });
  for (const value of [undefined, false, 0, '', 'text', {}, [], files.get(path).buffer, trap]) {
    await assert.rejects(read(() => value), { code: 'TLOG_FILES_VALUE', path });
    await assert.rejects(read(async () => [value][0] === trap ? undefined : value), { code: 'TLOG_FILES_VALUE', path });
  }
  assert.equal(ran, 0);
  for (const fail of [() => { throw new Error('lost'); }, async () => { throw Object.assign(new Error('lost'), { code: 'ENOENT' }); }]) await assert.rejects(read(fail), { code: 'TLOG_FILES_READ', path });
  for (const same of [bytes => new Uint8Array(bytes), async bytes => bytes, async bytes => new Uint8Array(bytes)]) assert.equal((await read(same)).result, 'GOOD');
  // One buffer for all files, also if it is cleared as soon as the callback has returned.
  const shared = new Uint8Array(1 << 16);
  const result = await checkLogFiles(tree, { onFinding, readFile(asked) {
    const bytes = files.get(asked);
    shared.set(bytes);
    queueMicrotask(() => shared.fill(0));
    return shared.subarray(0, bytes.length);
  } });
  assert.equal(result.result, 'GOOD');
});

test('settings, trees and a report that fails', async () => {
  const { tree, files } = buildLog(600);
  let reads = 0;
  const readFile = path => { reads++; return files.get(path); }, onFinding = () => {}, store = { readFile, onFinding };
  for (const [bad, options] of [[undefined], [null], [{}], [{ readFile }], [{ onFinding }], [{ readFile: 1, onFinding }], [{ readFile, onFinding: null }], [store, null], [store, { signal: null }], [store, { signal: {} }]])
    await assert.rejects(checkLogFiles(tree, bad, options), { code: 'TLOG_FILES_SETTINGS' });
  const root = tree.root, zero = Buffer.alloc(32);
  for (const bad of [undefined, null, {}, { size: 600, root }, { size: -1n, root }, { size: -1n, root: emptyRoot }, { size: 1n << 64n, root }, { size: 600n }, { size: 600n, root: root.subarray(1) },
    { size: 600n, root: Buffer.alloc(33) }, { size: 600n, root: root.toString('hex') }, { size: 600n, root: new Proxy(root, {}) }, { size: 0n, root: zero }])
    await assert.rejects(checkLogFiles(bad, store), { code: 'TLOG_FILES_TREE' });
  assert.equal(reads, 0);
  assert.deepEqual(await checkLogFiles({ size: 0n, root: emptyRoot }, store), { result: 'GOOD', files: 0, missing: 0, wrong: 0, undetermined: 0 });
  assert.equal(reads, 0);
  for (const fail of [() => { throw new Error('full'); }, async () => { throw new Error('full'); }])
    await assert.rejects(checkLogFiles(tree, { readFile: path => path === 'tile/0/001' ? null : files.get(path), onFinding: fail }), { code: 'TLOG_FILES_REPORT', path: 'tile/0/001' });
  // The methods keep their object, and a root that changes later has no effect.
  const own = { files, found: 0, readFile(path) { given.root.fill(0); return this.files.get(path); }, onFinding() { this.found++; } }, given = { size: 600n, root: Buffer.from(root) };
  assert.equal((await checkLogFiles(given, own)).result, 'GOOD');
  assert.equal(own.found, 0);
  own.files = damage(files, [{ path: 'tile/0/001', change: 'missing' }]);
  given.root = Buffer.from(root);
  assert.equal((await checkLogFiles(given, own)).missing, 1);
  assert.equal(own.found, 1);
});

test('no module of the log files gives its own bytes to an importer', async () => {
  const modules = await Promise.all(['tlog-tiles', 'tlog-files'].map(name => import(`./${name}.mjs`)));
  for (const module of modules) for (const [name, value] of Object.entries(module)) assert.ok(['function', 'number'].includes(typeof value), name);
  // The hash of the empty tree is given as a copy.
  const [{ isEmptyRoot, subtreeProofFromTiles }] = modules, empty = { size: 0n, root: emptyRoot }, given = () => subtreeProofFromTiles(empty, 0n, 0n, new Map()).root;
  given().fill(0);
  assert.deepEqual(given(), emptyRoot);
  // The comparison does not hand the hash to its argument.
  assert.throws(() => isEmptyRoot({ equals: () => assert.fail('the argument was called') }), TypeError);
  assert.deepEqual([emptyRoot, Buffer.alloc(32)].map(isEmptyRoot), [true, false]);
  for (const root of [Buffer.alloc(32), Buffer.alloc(32, 1)]) {
    assert.throws(() => subtreeProofFromTiles({ size: 0n, root }, 0n, 0n, new Map()), { code: 'TLOG_TILES_ROOT' });
    await assert.rejects(checkLogFiles({ size: 0n, root }, { readFile: () => null, onFinding: () => {} }), { code: 'TLOG_FILES_TREE' });
  }
});
