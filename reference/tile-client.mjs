// Reads hash tiles and entry bundles of a tlog-tiles log from its URL prefix. A log may
// delete a partial file once the full one is available, so a partial file that is gone is
// replaced with the full one. No hash is checked here: the bytes mean nothing before a
// function of tlog-tiles.mjs has checked them against a signed root.
import { isAbortSignal } from './signal.mjs';
import { formatEntriesPath, formatTilePath, parseEntriesPath, parseTilePath } from './tlog-tiles.mjs';

const failure = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
const hashBytes = 32, tileWidth = 256;
// The length prefix of an entry has two octets.
const maxEntryBytes = 2 + 65535;

// The rules for a prefix are those of a monitoring prefix.
function admitPrefix(prefix) {
  let url;
  try { url = typeof prefix === 'string' ? new URL(prefix) : null; } catch { url = null; }
  if (url === null || !['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.href.includes('?') || url.href.includes('#')) throw failure('TILE_READER_SETTINGS');
  return url.href + (url.href.endsWith('/') ? '' : '/');
}

// The decoded body, or null as soon as it is longer than `limit`.
async function boundedBody(response, limit) {
  const reader = response.body?.getReader(), chunks = [];
  let total = 0;
  while (reader) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks, total);
}

// `signal` ends every read of this reader; there is no other time limit. Both functions send
// one request, and one more for the full file if a partial one gets the status 404 or 410.
// They follow no redirect, repeat nothing and keep nothing. An error has the `path` of the
// file that failed.
//
// `readTile(path)` returns the hashes that the path names. Of a full tile in place of a
// partial one, these are the first ones. It is the `readTile` of the other modules.
// `readEntries(path)` returns the bytes and the path of the bundle that the log served, for
// the map that `entriesFromTiles` takes. A full bundle is not cut: its entries have no fixed
// length.
export function createTileReader(prefix, { signal } = {}) {
  const base = admitPrefix(prefix);
  if (!isAbortSignal(signal)) throw failure('TILE_READER_SETTINGS');

  // The bytes, or null if the status says that the file is gone and `optional` is set.
  async function get(path, limit, optional) {
    let status, body;
    try {
      const response = await fetch(base + path, { headers: { 'accept-encoding': 'gzip, identity' }, redirect: 'manual', signal });
      ({ status } = response);
      if (status === 200) body = await boundedBody(response, limit);
      else response.body?.cancel().catch(() => {});
    } catch { throw failure(signal.aborted ? 'TILE_READER_ABORTED' : 'TILE_READER_NETWORK', { path }); }
    if (optional && (status === 404 || status === 410)) return null;
    if (status !== 200) throw failure('TILE_READER_STATUS', { path, status });
    if (body === null) throw failure('TILE_READER_LENGTH', { path });
    return body;
  }
  async function read(path, parse, format, unit) {
    let file;
    try { file = parse(path); } catch { throw failure('TILE_READER_PATH'); }
    const partial = file.width < tileWidth, bytes = await get(path, unit * file.width, partial);
    if (bytes !== null) return { path, bytes, count: file.width, width: file.width };
    const full = format({ level: file.level, index: file.index });
    return { path: full, bytes: await get(full, unit * tileWidth, false), count: tileWidth, width: file.width };
  }
  return Object.freeze({
    async readTile(path) {
      const { path: served, bytes, count, width } = await read(path, parseTilePath, formatTilePath, hashBytes);
      if (bytes.length !== hashBytes * count) throw failure('TILE_READER_LENGTH', { path: served });
      return bytes.subarray(0, hashBytes * width);
    },
    async readEntries(path) {
      const { path: served, bytes } = await read(path, parseEntriesPath, formatEntriesPath, maxEntryBytes);
      return { path: served, bytes };
    },
  });
}
