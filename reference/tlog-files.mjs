// Checks that every file which the entries of a log need is there and has the right bytes,
// and computes damaged or missing hash tiles again. Nothing here writes a file or signs.
import { types as utilTypes } from 'node:util';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { isAbortSignal } from './signal.mjs';
import { copyBytes, formatEntriesPath, formatTilePath, inTile, isEmptyRoot, joinedHash, leafHash, splitBundle } from './tlog-tiles.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const requireValue = (condition, code, extra) => { if (!condition) throw failure(code, extra); };
const tileWidth = 256, topLevel = 7;
const tileHash = hashes => inTile(hashes, 0, tileWidth);

function admitTree(tree) {
  try {
    const { size, root: given } = tree, root = copyBytes(given, 32);
    requireValue(typeof size === 'bigint' && size >= 0n && size <= 0xffffffffffffffffn && root !== null &&
      (size > 0n || isEmptyRoot(root)), 'TLOG_FILES_TREE');
    return { size, root };
  } catch { throw failure('TLOG_FILES_TREE'); }
}

function admitSettings(store, options) {
  try {
    const { signal } = options;
    requireValue(signal === undefined || isAbortSignal(signal), 'TLOG_FILES_SETTINGS');
    return { readFile: store.readFile.bind(store), onFinding: store.onFinding.bind(store), signal };
  } catch { throw failure('TLOG_FILES_SETTINGS'); }
}

// Continues the root computation from the right: `right` is the hash of all entries after this
// partial tile, or null. A partial tile holds one complete range for each bit of its width.
function foldPartial(hashes, right) {
  let end = hashes.length / 32;
  for (let count = 1; end > 0; count *= 2) if (end & count) {
    end -= count;
    const left = inTile(hashes, end, count);
    right = right === null ? left : joinedHash(left, right);
  }
  return right;
}

// Takes one candidate for each partial tile so that together they give the root, or null.
// There are at most eight tiles with three candidates each.
function findPartials(candidates, root, right = null) {
  if (candidates.length === 0) return right.equals(root) ? [] : null;
  const [first, ...others] = candidates;
  for (const hashes of first) {
    const found = findPartials(others, root, foldPartial(hashes, right));
    if (found !== null) return [hashes, ...found];
  }
  return null;
}

// `size` and `root` must come from a verified checkpoint, or from a result of checkLogState.
// `readFile(path)` gives the bytes at a public path, or null. No append may run and no file may
// be removed meanwhile.
//
// The partial tiles together give the root. A set of them that does is right, and each hash in
// a right tile proves the full tile or the bundle below it. For each tile there are up to three
// candidates: the stored one, one from the stored tiles below it, and one from the entries.
// `onFinding` gets each file that is
// MISSING       not there;
// WRONG         different from what the root proves, or of an impossible length;
// UNDETERMINED  there, but nothing that the root proves says what it has to be.
// `bytes` is the content of a missing or wrong tile, if the root proves it.
export async function checkLogFiles(tree, store, options = {}) {
  const { size, root } = admitTree(tree), { readFile, onFinding, signal } = admitSettings(store, options);
  const count = { files: 0, missing: 0, wrong: 0, undetermined: 0 };

  // Gives null for a missing file, and `hashes` null for a file of an impossible length.
  // A bundle is read as its leaf hashes, which are the content of the level 0 tile above it.
  const load = async ({ level, width, path }) => {
    await nextTurn();
    requireValue(!signal?.aborted, 'TLOG_FILES_ABORTED');
    let value;
    try {
      value = readFile(path);
      // Bytes are used at once, so the caller can use one buffer for all files.
      if (!utilTypes.isProxy(value) && !utilTypes.isUint8Array(value)) value = await value;
    } catch { throw failure('TLOG_FILES_READ', { path }); }
    if (value === null) return null;
    requireValue(!utilTypes.isProxy(value) && utilTypes.isUint8Array(value), 'TLOG_FILES_VALUE', { path });
    if (level >= 0) return { hashes: copyBytes(value, 32 * width) };
    try { return { hashes: Buffer.concat(splitBundle(value, width, path).map(leafHash)) }; } catch { return { hashes: null }; }
  };
  const fileAt = (level, index, width = tileWidth) =>
    ({ level, index, width, path: level < 0 ? formatEntriesPath({ index, width }) : formatTilePath({ level, index, width }) });
  const childAt = ({ level, index, width }, i) => level === 0 ? fileAt(-1, index, width) : fileAt(level - 1, index * 256n + BigInt(i));
  const stored = async file => (await load(file))?.hashes ?? null;

  // The content of a tile from the files below it, or null. Each hash is that of the stored tile
  // below or, if there is none, of what the next level gives for it. With `fromEntries` it is the
  // other way round, so that stored tiles are used only where entries are missing.
  const compute = async (file, fromEntries) => {
    if (file.level === 0) return stored(childAt(file, 0));
    const hashes = [];
    for (let i = 0; i < file.width; i++) {
      const child = childAt(file, i), choices = [() => stored(child), () => compute(child, fromEntries)];
      if (fromEntries) choices.reverse();
      const content = await choices[0]() ?? await choices[1]();
      if (content === null) return null;
      hashes.push(tileHash(content));
    }
    return Buffer.concat(hashes);
  };

  const report = async (file, status, bytes) => {
    count[status.toLowerCase()]++;
    // The entries that the file covers.
    const span = 256n ** BigInt(Math.max(file.level, 0)), start = file.index * 256n * span;
    try {
      await onFinding({ path: file.path, status, bytes: bytes && Buffer.from(bytes), start, end: start + BigInt(file.width) * span });
    } catch { throw failure('TLOG_FILES_REPORT', { path: file.path }); }
  };
  // `content` is what the root proves for this file, or null. A stored tile can be wrong without
  // it, if its hash is not the one that the tile above has.
  const judge = async (file, found, content, differs = false) => {
    count.files++;
    const bytes = file.level < 0 ? null : content;
    if (found === null) await report(file, 'MISSING', bytes);
    else if (found.hashes === null) await report(file, 'WRONG', bytes);
    else if (content === null) await report(file, differs ? 'WRONG' : 'UNDETERMINED', null);
    else if (!found.hashes.equals(content)) await report(file, 'WRONG', bytes);
  };
  const checkBelow = async (file, content) => {
    if (file.level === 0) {
      const bundle = childAt(file, 0);
      return judge(bundle, await load(bundle), content);
    }
    for (let i = 0; i < file.width; i++) await checkFull(childAt(file, i), content && inTile(content, i, 1));
  };
  // `hash` is what the root proves for this full tile, or null.
  const checkFull = async (file, hash) => {
    const found = await load(file), fits = hashes => hashes !== null && tileHash(hashes).equals(hash);
    let content = null;
    if (hash !== null) {
      if (found !== null && fits(found.hashes)) content = found.hashes;
      for (const fromEntries of file.level === 0 ? [false] : [false, true]) if (content === null) {
        const computed = await compute(file, fromEntries);
        if (fits(computed)) content = computed;
      }
    }
    await judge(file, found, content, hash !== null);
    await checkBelow(file, content);
  };

  if (size > 0n) {
    const partials = [];
    for (let level = 0; level <= topLevel; level++) {
      const width = Number((size >> BigInt(8 * level)) & 255n);
      if (width > 0) partials.push(fileAt(level, size >> BigInt(8 * level + 8), width));
    }
    const found = [], candidates = [];
    for (const file of partials) {
      const given = await load(file);
      found.push(given);
      candidates.push(given?.hashes ? [given.hashes] : []);
    }
    let contents = findPartials(candidates, root);
    for (const fromEntries of [false, true]) if (contents === null) {
      for (const [i, file] of partials.entries()) {
        if (file.level === 0 && fromEntries) continue;
        const computed = await compute(file, fromEntries);
        if (computed !== null && !candidates[i].some(hashes => hashes.equals(computed))) candidates[i].push(computed);
      }
      contents = findPartials(candidates, root);
    }
    for (let i = partials.length - 1; i >= 0; i--) {
      const content = contents && contents[i];
      await judge(partials[i], found[i], content);
      await checkBelow(partials[i], content);
    }
  }
  return { result: count.missing + count.wrong + count.undetermined === 0 ? 'GOOD' : 'FAULTY', ...count };
}
