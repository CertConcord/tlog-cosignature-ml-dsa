// Logs with damaged files for the tests and vectors of checkLogFiles. Nothing here is signed.
import { createHash } from 'node:crypto';
import { checkLogFiles } from './tlog-files.mjs';
import { appendEntries } from './tlog-tiles.mjs';

export const entryPrefix = 'certconcord-files-', emptyRoot = createHash('sha256').digest();
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

const logs = new Map();
// The tree and the files that an append of all entries at once writes. These are the files that
// the check needs.
export function buildLog(size) {
  if (!logs.has(size)) {
    const entries = Array.from({ length: size }, (_, i) => Buffer.from(`${entryPrefix}${i}`));
    const { root, files } = appendEntries({ size: 0n, root: emptyRoot }, entries, new Map());
    logs.set(size, { tree: { size: BigInt(size), root }, files: new Map(files.map(({ path, bytes }) => [path, bytes])) });
  }
  return logs.get(size);
}

const flip = (bytes, at) => { const copy = Buffer.from(bytes); copy[at] ^= 1; return copy; };
export const changes = {
  missing: () => null,
  'first-bit': bytes => flip(bytes, bytes.length > 0 && bytes[0] === 0 ? 2 : 0),
  'last-bit': bytes => flip(bytes, bytes.length - 1),
  'one-byte-short': bytes => bytes.subarray(0, bytes.length - 1),
  'one-byte-long': bytes => Buffer.concat([bytes, Buffer.alloc(1)]),
};

// `path` is one file, or a folder with a slash at the end.
export function damage(files, faults) {
  const now = new Map(files);
  for (const { path, change } of faults) for (const [name, bytes] of files)
    if (name === path || path.endsWith('/') && name.startsWith(path)) now.set(name, changes[change](bytes));
  return now;
}

export async function check(tree, files, options) {
  const findings = [], reads = new Map();
  const result = await checkLogFiles(tree, {
    readFile(path) {
      reads.set(path, (reads.get(path) ?? 0) + 1);
      return files.get(path) ?? null;
    },
    onFinding: finding => { findings.push(finding); },
  }, options);
  return { ...result, findings, reads };
}

export const maxListed = 20;
export async function runCase({ size, rootHex, faults }) {
  const log = buildLog(size), root = rootHex === undefined ? log.tree.root : Buffer.from(rootHex, 'hex');
  try {
    const { result, files, missing, wrong, undetermined, findings } = await check({ size: BigInt(size), root }, damage(log.files, faults));
    const list = findings.map(({ path, status, bytes, start, end }) =>
      ({ path, status, start: String(start), end: String(end), bytesSha256: bytes && sha(bytes) }));
    return { expected: result, files, missing, wrong, undetermined,
      ...(list.length > maxListed ? { findingsSha256: sha(list.map(item => Object.values(item).join(' ') + '\n').join('')) } : { findings: list }) };
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { expected: error.code };
  }
}
