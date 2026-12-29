import assert from 'node:assert/strict';
import { emptyTreeHash } from './consistency.mjs';
import { callEntries, expectedOf, oldEntries, runCase } from './tlog-commit-fixtures.mjs';
import { appendEntries, entriesFromTiles, requiredEntryFiles } from './tlog-tiles.mjs';
import { encodeSubtreeRequest, parseSubtreeRequest } from './transport.mjs';

export const logEntries = (vector, item, written = true) =>
  [...oldEntries(vector, item), ...(written ? callEntries(vector, item, 'a') : []), ...callEntries(vector, item, 'c')];

export function entryChange(entries, index, field = 'entry') {
  const first = index - index % 256;
  const width = Math.min(256, entries.length - first);
  const path = `tile/entries/${String(first / 256).padStart(3, '0')}` + (width < 256 ? `.p/${width}` : '');
  const prefix = entries.slice(first, index).reduce((size, entry) => size + 2 + entry.length, 0);
  // The low byte of the length changes the framing by one, without changing the file size.
  return `change ${path} ${prefix + (field === 'length' ? 1 : 2)}`;
}

const root = Buffer.from('SBNJTRN+FjG7owHVrKtue7eqdM4RhdRWVl71HXN2d7I=', 'base64');
const checkpoint = extension => `log.example/l\n1\n${root.toString('base64')}\n${extension}\n\n\u2014 witness.example/w AQIDBAkJCQkJCQkJ\n`;
const request = { start: 0n, end: 1n, root };

export async function runEntryFileCase(vector, item, signer) {
  if (item.call === 'commitAppend') {
    const { outcome } = await runCase(vector, item, signer);
    for (const answer of Object.values(outcome.answers)) if (answer?.checkpoint)
      answer.checkpoint = Object.keys(vector.checkpoints).find(id => vector.checkpoints[id].text === answer.checkpoint) ?? assert.fail('unplanned checkpoint');
    return { expected: expectedOf(outcome), ...outcome };
  }
  if (item.call === 'entriesFromTiles') {
    const source = vector.cases.find(({ id }) => id === item.from);
    const all = logEntries(vector, source), make = size => appendEntries({ size: 0n, root: emptyTreeHash }, all.slice(0, size), new Map());
    const tree = make(item.size), files = new Map(tree.files.map(({ path, bytes }) => [path, bytes]));
    const start = BigInt(item.start), end = BigInt(item.end);
    const { tiles, bundles } = requiredEntryFiles(tree.size, start, end);
    const supplied = new Map([...tiles, ...bundles].map(({ path }) => [path, files.get(path)]));
    const [, path, offset] = source.steps.find(step => step.startsWith('change ')).split(' ');
    const bytes = Buffer.from(make(all.length).files.find(file => file.path === path).bytes);
    bytes[Number(offset)] ^= 1;
    supplied.delete(bundles[0].path);
    supplied.set(path, bytes);
    try {
      entriesFromTiles(tree, start, end, supplied);
      return { expected: 'VALID' };
    } catch (error) {
      if (typeof error.code !== 'string') throw error;
      return { expected: error.code, path: error.path, index: String(error.index) };
    }
  }
  assert.equal(item.call, 'encodeSubtreeRequest');
  const value = { ...request, proof: Array(item.proof ?? 0).fill(root), checkpoint: checkpoint(item.fill.repeat(item.count) + (item.tail ?? '')) };
  let text;
  try {
    text = encodeSubtreeRequest(value);
  } catch (error) {
    if (typeof error.code !== 'string') throw error;
    return { expected: error.code };
  }
  const parsed = parseSubtreeRequest(text);
  assert.deepEqual(parsed, { ...value, origin: 'log.example/l' });
  return { expected: 'VALID', bytes: Buffer.byteLength(text), parsed: true };
}
