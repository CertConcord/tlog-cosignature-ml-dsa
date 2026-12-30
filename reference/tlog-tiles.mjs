// Builds Merkle proofs offline from C2SP tlog-tiles hash tiles (tag tlog-tiles/v1.0.0),
// authenticates the entries of its entry bundles and makes the files that a log writes
// for new entries. The caller fetches and stores the files. Nothing here opens a network
// connection or signs.
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';
import { copyOwnSlots } from './array-slots.mjs';
import { validSubtreeProof } from './transport.mjs';

const failure = (code, path) => Object.assign(new Error(code), path === undefined ? { code } : { code, path });
const requireValue = (condition, code, path) => { if (!condition) throw failure(code, path); };
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(typedArrayProto, 'buffer').get;
const NativeUint8Array = Uint8Array;
const mapEntries = Map.prototype.entries;
// Not exported, since an importer could change its bytes.
const emptyHash = createHash('sha256').digest();
// isEmptyRoot is also used by tlog-files.mjs and tlog-policy.mjs.
export const isEmptyRoot = root => emptyHash.equals(root);
export const joinedHash = (left, right) => createHash('sha256').update(Buffer.concat([Buffer.from([1]), left, right])).digest();
export const leafHash = entry => createHash('sha256').update(Buffer.from([0])).update(entry).digest();
const isSize = value => typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn;

const tileWidth = 256;
// A level 0 tile of the largest tree has an index below 2^56.
const maxTileIndex = (1n << 56n) - 1n;
// An entry with its uint16 length.
const maxEntryBytes = 2 + 0xffff;

// Copies `length` bytes, or returns null when the value has another length. Exported
// for other files of this component only; not a public entry point.
export function copyBytes(value, length) {
  if (utilTypes.isProxy(value) || !utilTypes.isUint8Array(value) || Reflect.apply(nativeByteLength, value, []) !== length) return null;
  const copy = Buffer.alloc(length);
  copy.set(new NativeUint8Array(Reflect.apply(nativeBuffer, value, []), Reflect.apply(nativeByteOffset, value, []), length));
  return copy;
}

function formatPath(folder, index, width) {
  requireValue(typeof index === 'bigint' && index >= 0n && index <= maxTileIndex, 'TLOG_TILES_PATH');
  requireValue(Number.isInteger(width) && width >= 1 && width <= tileWidth, 'TLOG_TILES_PATH');
  const digits = String(index), padded = digits.padStart(Math.ceil(digits.length / 3) * 3, '0');
  const elements = padded.match(/.{3}/g);
  const last = elements.pop();
  return `tile/${folder}/${elements.map(element => `x${element}/`).join('')}${last}${width === tileWidth ? '' : `.p/${width}`}`;
}

// Path of a hash tile relative to the URL prefix of the log.
export function formatTilePath({ level, index, width = tileWidth }) {
  requireValue(Number.isInteger(level) && level >= 0 && level <= 63, 'TLOG_TILES_PATH');
  return formatPath(level, index, width);
}

// Path of an entry bundle.
export function formatEntriesPath({ index, width = tileWidth }) {
  return formatPath('entries', index, width);
}

export function parseTilePath(path) {
  const match = typeof path === 'string' && path.length <= 64 &&
    /^tile\/([0-9]{1,2})\/((?:x[0-9]{3}\/)*[0-9]{3})(?:\.p\/([0-9]{1,3}))?$/.exec(path);
  requireValue(match && match[0] === path, 'TLOG_TILES_PATH');
  const tile = { level: Number(match[1]), index: BigInt(match[2].replace(/[x/]/g, '')), width: match[3] === undefined ? tileWidth : Number(match[3]) };
  // Leading zeros, a leading x000 element and widths 0 and 256 do not survive this.
  requireValue(formatTilePath(tile) === path, 'TLOG_TILES_PATH');
  return tile;
}

export function parseEntriesPath(path) {
  requireValue(typeof path === 'string' && path.startsWith('tile/entries/'), 'TLOG_TILES_PATH');
  const { index, width } = parseTilePath(path.replace('entries', '0'));
  return { index, width };
}

// Largest power of two below n, for n > 1.
const split = n => 1n << BigInt((n - 1n).toString(2).length - 1);
const isPowerOfTwo = n => (n & (n - 1n)) === 0n;

function checkRange(size, start, end) {
  requireValue(isSize(size) && isSize(start) && isSize(end) && start <= end && end <= size, 'TLOG_TILES_RANGE');
  if (end - start > 1n) {
    const span = isPowerOfTwo(end - start) ? end - start : split(end - start) * 2n;
    requireValue(start % span === 0n, 'TLOG_TILES_RANGE');
  }
}

// Every hash below is the root of a leaf range [lo, hi). A range of 2^h leaves is
// complete: it covers 2^(h mod 8) entries of one tile at level floor(h / 8).
function* completeRanges(lo, hi) {
  while (!isPowerOfTwo(hi - lo)) {
    const middle = lo + split(hi - lo);
    yield [lo, middle];
    lo = middle;
  }
  yield [lo, hi];
}

// Ranges of the subtree consistency proof of [start, end) in [0, size), in proof
// order (MTC draft-09 Section 4.4). `known` is false once the verifier no longer
// has the hash of the part that is left.
function proofRanges(lo, hi, start, end, known) {
  if (lo === start && hi === end) return known ? [] : [[lo, hi]];
  const middle = lo + split(hi - lo);
  if (end <= middle) return [...proofRanges(lo, middle, start, end, known), [middle, hi]];
  if (start >= middle) return [...proofRanges(middle, hi, start, end, known), [lo, middle]];
  return [...proofRanges(middle, hi, middle, end, false), [lo, middle]];
}

const coordinates = (lo, hi) => {
  const height = (hi - lo).toString(2).length - 1, level = Math.floor(height / 8);
  const first = lo >> BigInt(8 * level);
  return { level, index: first >> 8n, offset: Number(first & 255n), count: 1 << (height % 8) };
};

const widthAt = (size, level, index) => {
  const width = (size >> BigInt(8 * level)) - index * 256n;
  return width < 256n ? Number(width) : tileWidth;
};

// Tiles for the root, for some leaf ranges and for whole level 0 tiles, in the order
// in which they are authenticated. The partial tiles of a tree hold exactly the
// complete ranges that form its root. Every full tile has its hash in a parent tile,
// so its ancestors up to a partial tile are needed too.
function listTiles(size, ranges, leafTiles) {
  const tiles = new Map();
  const need = (level, index) => {
    const tile = { level, index, width: widthAt(size, level, index) };
    const path = formatTilePath(tile);
    if (tiles.has(path)) return;
    tiles.set(path, { ...tile, path });
    if (tile.width === tileWidth) need(level + 1, index >> 8n);
  };
  for (const range of [[0n, size], ...ranges])
    for (const [lo, hi] of completeRanges(...range)) {
      const { level, index } = coordinates(lo, hi);
      need(level, index);
    }
  for (const index of leafTiles) need(0, index);
  const partialFirst = (a, b) => (a.width === tileWidth) - (b.width === tileWidth);
  return [...tiles.values()].sort((a, b) => partialFirst(a, b) || b.level - a.level || (a.index < b.index ? -1 : 1));
}

function plan(size, start, end) {
  checkRange(size, start, end);
  // The proof is empty and the hash is that of the empty tree or of the whole tree.
  if (start === end || (start === 0n && end === size)) return { tiles: [], proof: [] };
  const proof = proofRanges(0n, size, start, end, true);
  return { tiles: listTiles(size, [[start, end], ...proof], []), proof };
}

// Lists the tiles that prove [start, end) in a tree of `size` leaves. All of them
// belong to that tree size.
export function requiredTiles(size, start, end) {
  return plan(size, start, end).tiles.map(tile => Object.freeze({ ...tile }));
}

// Copies a bundle and splits it into exactly `count` uint16 length-prefixed entries.
export function splitBundle(value, count, path) {
  const length = utilTypes.isProxy(value) || !utilTypes.isUint8Array(value) ? 0 : Reflect.apply(nativeByteLength, value, []);
  requireValue(length >= 2 * count && length <= maxEntryBytes * count, 'TLOG_TILES_ENTRIES', path);
  const bytes = copyBytes(value, length), entries = [];
  let at = 0;
  for (let i = 0; i < count; i++) {
    requireValue(at + 2 <= length, 'TLOG_TILES_ENTRIES', path);
    const end = at + 2 + bytes.readUInt16BE(at);
    entries.push(bytes.subarray(at + 2, end));
    at = end;
  }
  // Also refuses a last entry that is cut.
  requireValue(at === length, 'TLOG_TILES_ENTRIES', path);
  return entries;
}

function admitFiles(tiles, bundles, supplied, acceptFull = true) {
  requireValue(!utilTypes.isProxy(supplied) && utilTypes.isMap(supplied), 'TLOG_TILES_INPUT');
  const wanted = new Map();
  // A log may delete a partial file once the full one is available.
  const want = (file, fullPath) => { wanted.set(file.path, file); if (acceptFull) wanted.set(fullPath, file); };
  for (const tile of tiles) want(tile, formatTilePath({ level: tile.level, index: tile.index }));
  for (const bundle of bundles) want(bundle, formatEntriesPath({ index: bundle.index }));
  const data = new Map();
  for (const [path, bytes] of Reflect.apply(mapEntries, supplied, [])) {
    const tile = wanted.get(path);
    requireValue(tile && !data.has(tile), 'TLOG_TILES_UNREQUESTED', path);
    const count = path === tile.path ? tile.width : tileWidth;
    if (tile.level === undefined) {
      // Entries after the requested width are not authenticated and are dropped.
      data.set(tile, splitBundle(bytes, count, path).slice(0, tile.width));
      continue;
    }
    const copy = copyBytes(bytes, 32 * count);
    requireValue(copy, 'TLOG_TILES_LENGTH', path);
    // Hashes after the requested width are not authenticated and are dropped.
    data.set(tile, copy.subarray(0, 32 * tile.width));
  }
  for (const file of [...tiles, ...bundles]) requireValue(data.has(file), 'TLOG_TILES_MISSING', file.path);
  return data;
}

function admitRoot(size, root) {
  const treeRoot = copyBytes(root, 32);
  requireValue(treeRoot, 'TLOG_TILES_INPUT');
  requireValue(size !== 0n || isEmptyRoot(treeRoot), 'TLOG_TILES_ROOT');
  return treeRoot;
}

// The hash over `count` entries of a tile, for a power of two.
export const inTile = (bytes, offset, count) => count === 1 ? Buffer.from(bytes.subarray(32 * offset, 32 * offset + 32))
  : joinedHash(inTile(bytes, offset, count / 2), inTile(bytes, offset + count / 2, count / 2));

// The hash function for leaf ranges, from tiles by level and index.
const rangeHash = byPlace => (lo, hi) => {
  const parts = [...completeRanges(lo, hi)].map(range => {
    const { level, index, offset, count } = coordinates(...range);
    return inTile(byPlace.get(`${level}/${index}`), offset, count);
  });
  return parts.reduceRight((right, left) => joinedHash(left, right));
};

// Checks every tile against the root and returns the hash function for leaf ranges.
function authenticateTiles(size, treeRoot, tiles, data) {
  const byPlace = new Map(tiles.map(tile => [`${tile.level}/${tile.index}`, data.get(tile)]));
  const hashOf = rangeHash(byPlace);
  // First the partial tiles against the root. A mismatch cannot name one tile.
  requireValue(hashOf(0n, size).equals(treeRoot), 'TLOG_TILES_ROOT');
  // Then each full tile against its entry in a parent that is already checked.
  for (const { level, index, width, path } of tiles) {
    if (width !== tileWidth) continue;
    const entry = inTile(byPlace.get(`${level + 1}/${index >> 8n}`), Number(index & 255n), 1);
    requireValue(inTile(byPlace.get(`${level}/${index}`), 0, tileWidth).equals(entry), 'TLOG_TILES_ROOT', path);
  }
  return hashOf;
}

// `size` and `root` must come from a verified checkpoint. Returns the hash of
// [start, end) and its subtree consistency proof.
export function subtreeProofFromTiles({ size, root }, start, end, supplied) {
  const { tiles, proof: ranges } = plan(size, start, end);
  const treeRoot = admitRoot(size, root);
  const data = admitFiles(tiles, [], supplied);
  if (start === end) return { start, end, root: Buffer.from(emptyHash), proof: [] };
  if (tiles.length === 0) return { start, end, root: treeRoot, proof: [] };
  const hashOf = authenticateTiles(size, treeRoot, tiles, data);
  const result = { start, end, root: hashOf(start, end), proof: ranges.map(range => hashOf(...range)) };
  requireValue(validSubtreeProof(result, { size, root: treeRoot }), 'TLOG_TILES_ROOT');
  return result;
}

// Inclusion proof of one entry, for a tlog-proof file.
export function inclusionProofFromTiles({ size, root }, index, supplied) {
  requireValue(isSize(index) && isSize(size) && index < size, 'TLOG_TILES_RANGE');
  const leaf = subtreeProofFromTiles({ size, root }, index, index + 1n, supplied);
  return { index, leafHash: leaf.root, proof: leaf.proof };
}

// Consistency proof from an earlier size, for an add-checkpoint request.
export function consistencyProofFromTiles(tree, oldSize, supplied) {
  const { root, proof } = subtreeProofFromTiles(tree, 0n, oldSize, supplied);
  return { oldSize, oldRoot: root, proof };
}

function planEntries(size, start, end) {
  requireValue(isSize(size) && isSize(start) && isSize(end) && start <= end && end <= size, 'TLOG_TILES_RANGE');
  if (start === end) return { tiles: [], bundles: [] };
  const bundles = [];
  for (let index = start >> 8n; index <= (end - 1n) >> 8n; index++) {
    const width = widthAt(size, 0, index);
    bundles.push({ index, width, path: formatEntriesPath({ index, width }) });
  }
  return { tiles: listTiles(size, [], bundles.map(bundle => bundle.index)), bundles };
}

// Compares each entry of a bundle in [start, end) with its leaf hash and returns these entries
// with indexes.
const checkBundle = (bundle, data, hashOf, start = 0n, end = 1n << 64n) => data.get(bundle).flatMap((bytes, offset) => {
  const index = bundle.index * 256n + BigInt(offset);
  if (index < start || index >= end) return [];
  if (!leafHash(bytes).equals(hashOf(index, index + 1n))) throw Object.assign(failure('TLOG_TILES_ENTRY_HASH', bundle.path), { index });
  return { index, bytes };
});

// Lists the hash tiles and entry bundles that authenticate the entries [start, end).
// The range need not be a subtree. The caller bounds its length.
export function requiredEntryFiles(size, start, end) {
  const { tiles, bundles } = planEntries(size, start, end);
  return { tiles: tiles.map(tile => Object.freeze({ ...tile })), bundles: bundles.map(bundle => Object.freeze({ ...bundle })) };
}

// `size` and `root` must come from a verified checkpoint. Returns the entries
// [start, end) after every entry of every listed bundle has matched its leaf hash.
export function entriesFromTiles(tree, start, end, supplied) {
  return readEntries(tree, start, end, supplied, true);
}

// The same, but a wrong entry outside [start, end) is no fault if its bundle is full. A partial
// bundle is checked as a whole, because the next append needs all of it. Exported for
// tlog-commit.mjs only; not a public entry point.
export function ownEntriesFromTiles(tree, start, end, supplied) {
  return readEntries(tree, start, end, supplied, false);
}

function readEntries({ size, root }, start, end, supplied, whole) {
  const { tiles, bundles } = planEntries(size, start, end);
  const treeRoot = admitRoot(size, root);
  const data = admitFiles(tiles, bundles, supplied);
  if (start === end) return [];
  const hashOf = authenticateTiles(size, treeRoot, tiles, data);
  const result = [];
  for (const bundle of bundles)
    for (const { index, bytes } of whole || bundle.width < tileWidth ? checkBundle(bundle, data, hashOf) : checkBundle(bundle, data, hashOf, start, end))
      if (index >= start && index < end) result.push({ index, entry: copyBytes(bytes, bytes.length) });
  return result;
}

function planAppend(size) {
  requireValue(isSize(size), 'TLOG_TILES_RANGE');
  const index = size >> 8n, width = Number(size & 255n);
  return { tiles: size === 0n ? [] : listTiles(size, [], []), bundles: width === 0 ? [] : [{ index, width, path: formatEntriesPath({ index, width }) }] };
}

// `files` are files of a tree that a log has stored but not published. Checks them as far as they
// show it themselves, without another file: each path and length, the root if the partial tile of
// every level is among them, each full tile against its parent, each entry against its leaf hash,
// and last that each entry bundle and the level 0 tile of its place are both there or both not. A
// partial tile is not checked if that of another level is not there, a full tile is not checked if
// its parent is not there, and no entry is checked if both files of its pair are not there. An
// error names the lower file of two that differ; the upper one can be the wrong one. Exported for
// tlog-commit.mjs only; not a public entry point.
export function checkStoredFiles({ size, root }, files) {
  const tiles = new Map(), bundles = [], seen = new Set();
  for (const { path, bytes } of files) {
    const bundle = path.startsWith('tile/entries/'), { level = 0, index, width } = bundle ? parseEntriesPath(path) : parseTilePath(path);
    // The path of a file of one tree has the one width of its place.
    requireValue(width === widthAt(size, level, index) && !seen.has(path), 'TLOG_TILES_UNREQUESTED', path);
    seen.add(path);
    if (bundle) bundles.push({ index, path, entries: splitBundle(bytes, width, path) });
    else {
      requireValue(bytes.length === 32 * width, 'TLOG_TILES_LENGTH', path);
      tiles.set(`${level}/${index}`, { level, index, width, path, bytes });
    }
  }
  const last = size === 0n ? [] : listTiles(size, [], []).map(({ level, index }) => tiles.get(`${level}/${index}`));
  if (last.length > 0 && last.every(Boolean))
    requireValue(rangeHash(new Map(last.map(({ level, index, bytes }) => [`${level}/${index}`, bytes])))(0n, size).equals(root), 'TLOG_TILES_ROOT');
  for (const { level, index, width, path, bytes } of tiles.values()) {
    const parent = width === tileWidth && tiles.get(`${level + 1}/${index >> 8n}`);
    if (parent) requireValue(inTile(bytes, 0, tileWidth).equals(inTile(parent.bytes, Number(index & 255n), 1)), 'TLOG_TILES_ROOT', path);
  }
  for (const { index, path, entries } of bundles) {
    const tile = tiles.get(`0/${index}`);
    if (tile) entries.forEach((entry, i) => {
      if (!leafHash(entry).equals(inTile(tile.bytes, i, 1))) throw Object.assign(failure('TLOG_TILES_ENTRY_HASH', path), { index: index * 256n + BigInt(i) });
    });
  }
  // An append stores each entry bundle with the level 0 tile of its place. Without one of the
  // two, the entries of that place were not compared.
  const paired = new Set(bundles.map(({ index }) => index));
  for (const { level, index, width } of tiles.values())
    requireValue(level !== 0 || paired.has(index), 'TLOG_TILES_MISSING', formatEntriesPath({ index, width }));
  for (const { index, entries } of bundles)
    requireValue(tiles.has(`0/${index}`), 'TLOG_TILES_MISSING', formatTilePath({ level: 0, index, width: entries.length }));
}

// Lists the files that an append to a tree of `size` entries continues: the partial tile
// of every level and the partial entry bundle.
export function requiredAppendFiles(size) {
  const { tiles, bundles } = planAppend(size);
  return { tiles: tiles.map(tile => Object.freeze({ ...tile })), bundles: bundles.map(bundle => Object.freeze({ ...bundle })) };
}

// Lists which of the files at `paths` a log can remove: the partial files whose full file is at
// one of `paths` too and belongs to a tree of `size` entries. `size` must be that of the
// checkpoint that clients read. The size of the stored state can be larger, and then the files
// that checkLogState needs after a restore can be in the result (draft section 9). Other paths
// are left out. Nothing here removes a file.
export function removablePartialFiles(size, paths) {
  requireValue(isSize(size), 'TLOG_TILES_RANGE');
  requireValue(!utilTypes.isProxy(paths) && Array.isArray(paths), 'TLOG_TILES_INPUT');
  const present = new Set(copyOwnSlots(paths, paths.length, 'TLOG_TILES_INPUT'));
  return [...present].filter(path => {
    requireValue(typeof path === 'string', 'TLOG_TILES_INPUT');
    const bundle = path.startsWith('tile/entries/');
    let file;
    try { file = bundle ? parseEntriesPath(path) : parseTilePath(path); } catch { return false; }
    const { level = 0, index, width } = file;
    return width < tileWidth && (index + 1n) << BigInt(8 * level + 8) <= size &&
      present.has(bundle ? formatEntriesPath({ index }) : formatTilePath({ level, index }));
  });
}

// Copies new entries and names a bad one by its index from `size`. Exported for
// tlog-commit.mjs only; not a public entry point.
export function admitEntries(size, entries) {
  requireValue(!utilTypes.isProxy(entries) && Array.isArray(entries), 'TLOG_TILES_INPUT');
  const { length } = entries, copies = [];
  requireValue(isSize(size + BigInt(length)), 'TLOG_TILES_RANGE');
  for (let i = 0; i < length; i++) {
    let copy = null;
    // A getter can throw, and so does a value without bytes or with a buffer that was transferred.
    try {
      const entry = entries[i], bytes = Reflect.apply(nativeByteLength, entry, []);
      if (bytes <= 0xffff) copy = copyBytes(entry, bytes);
    } catch { /* reported below */ }
    if (copy === null) throw Object.assign(failure('TLOG_TILES_ENTRIES'), { index: size + BigInt(i) });
    copies.push(copy);
  }
  return copies;
}

// `size` and `root` must be those of the last checkpoint that the log signed, or of a state
// that it stored before the public files. Checks the files of requiredAppendFiles against
// them, and returns the size and root of the tree with the new entries and its new files. A
// file comes after the files that it refers to: the entry bundles, then the hash tiles from
// level 0 up. The caller stores all of them before it signs a checkpoint.
export function appendEntries({ size, root }, entries, supplied) {
  const { tiles, bundles } = planAppend(size);
  const added = admitEntries(size, entries), treeRoot = admitRoot(size, root);
  // A full file at the place of a partial one means that a larger tree was written.
  const data = admitFiles(tiles, bundles, supplied, false);
  if (size > 0n) {
    const hashOf = authenticateTiles(size, treeRoot, tiles, data);
    for (const bundle of bundles) checkBundle(bundle, data, hashOf);
  }
  if (added.length === 0) return { size, root: treeRoot, files: [] };

  const newSize = size + BigInt(added.length), files = [], byPlace = new Map();
  // Continues the items of the partial file and cuts them at multiples of 256.
  const cut = (items, index) => Array.from({ length: Math.ceil(items.length / tileWidth) }, (_, i) =>
    ({ index: index + BigInt(i), items: items.slice(tileWidth * i, tileWidth * (i + 1)) }));
  const framed = entry => {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(entry.length);
    return [length, entry];
  };
  for (const { index, items } of cut([...bundles.flatMap(bundle => data.get(bundle)), ...added], size >> 8n))
    files.push({ path: formatEntriesPath({ index, width: items.length }), bytes: Buffer.concat(items.flatMap(framed)) });

  let hashes = added.map(leafHash);
  for (let level = 0; level < 8; level++) {
    const old = data.get(tiles.find(tile => tile.level === level)) ?? Buffer.alloc(0), next = [];
    const oldHashes = Array.from({ length: old.length / 32 }, (_, i) => old.subarray(32 * i, 32 * i + 32));
    for (const { index, items } of cut([...oldHashes, ...hashes], size >> BigInt(8 * level + 8))) {
      const bytes = Buffer.concat(items), width = items.length;
      if (hashes.length > 0) files.push({ path: formatTilePath({ level, index, width }), bytes });
      // Only a full tile has a hash at the level above.
      if (width === tileWidth) next.push(inTile(bytes, 0, tileWidth));
      else byPlace.set(`${level}/${index}`, bytes);
    }
    hashes = next;
  }
  return { size: newSize, root: rangeHash(byPlace)(0n, newSize), files };
}
