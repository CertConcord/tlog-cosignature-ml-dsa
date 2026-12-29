// Runs the cases of vectors/line-limit-quorum.json. Used by the vector builder and the Node
// test only.
import { runCase as runPublish } from './tlog-publish-fixtures.mjs';
import { runCase as runCollect } from './witness-collect-fixtures.mjs';

// The names of the first log lines of a checkpoint, so that a case only gives their number.
const logNames = (checkpoint, count) => Array.from({ length: count }, (_, i) => `${checkpoint}-log-${i}`);
const isLog = name => /-log-\d+$/.test(name);

// `extension` is the length of an extension line of `x`.
function noteOf(vector, note) {
  if (note === null) return null;
  const { origin, size, rootHex, extension } = vector.checkpoints[note.checkpoint];
  const body = [origin, size, Buffer.from(rootHex, 'hex').toString('base64'), ...(extension ? ['x'.repeat(extension)] : []), ''].join('\n');
  return { text: `${body}\n${[...logNames(note.checkpoint, note.logs), ...note.lines].map(name => vector.lines[name].text).join('')}` };
}

async function publish(vector, item) {
  const logs = Math.max(...Object.values(item.calls).map(({ logs }) => logs));
  const { outcome } = await runPublish(vector, { ...item, stored: noteOf(vector, item.stored),
    policy: [...Array.from({ length: logs }, (_, i) => `log <log-${i}>`), ...item.policy],
    calls: Object.fromEntries(Object.entries(item.calls).map(([id, note]) => [id, { note: noteOf(vector, note) }])) });
  const { sha256, lines } = outcome.final;
  return { ...outcome, final: { sha256, logs: lines.filter(isLog).length, lines: lines.filter(name => !isLog(name)) } };
}

export const runCase = (vector, item) => item.function === 'publishCheckpoint' ? publish(vector, item)
  : runCollect({ ...vector, checkpoints: undefined }, item);
