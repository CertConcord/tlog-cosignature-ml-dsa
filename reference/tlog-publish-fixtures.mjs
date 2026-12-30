// Replays the cases of vectors/tlog-publish.json, which fix the order of the store
// operations. Used by the vector builder and the Node test only.
import { readFileSync } from 'node:fs';
import { sha } from './checkpoint-follow-fixtures.mjs';
import { checkpointBody, verifierKey } from './key-rotation-fixtures.mjs';
import { parseTlogPolicy } from './tlog-policy.mjs';
import { countingForCase, removeCountMarker } from './quorum-count-fixtures.mjs';
import { publishForCase } from './superseded-fixtures.mjs';

export const sourcePath = 'vectors/tlog-policy.json';
const policies = JSON.parse(readFileSync(new URL(`../${sourcePath}`, import.meta.url)));
const settle = () => new Promise(resolve => setImmediate(resolve));

// `none` and `one` are the two texts of one checkpoint in tlog-policy.json; `one` has an
// extension line.
const bodyOf = (vector, id) => policies.bodies[id] ?? checkpointBody(vector.checkpoints[id]);
const lineOf = (vector, id) => vector.lines[id]?.text ?? policies.lines[id];
// Lines of unlisted keys. `mark` changes the signature and not the key ID, and `bytes`
// makes the signature of the last line longer.
const fillLine = (index, mark, bytes = 1) => `\u2014 filler.example/${index} ${Buffer.concat([Buffer.alloc(4, index + 1), Buffer.alloc(bytes, mark)]).toString('base64')}\n`;
export function noteOf(vector, value) {
  if (value === null || value.text !== undefined) return value?.text ?? null;
  const { checkpoint, lines, fill: { count, mark = 0, bytes } = { count: 0 } } = value;
  return `${bodyOf(vector, checkpoint)}\n${lines.map(id => lineOf(vector, id)).join('')}${Array.from({ length: count }, (_, i) => fillLine(i, mark, i === count - 1 ? bytes : 1)).join('')}`;
}
// The names of the lines of a stored note, so that a case shows which ones were kept.
export function namesOf(vector, text) {
  const names = new Map([...Object.keys(policies.lines), ...Object.keys(vector.lines)].map(id => [lineOf(vector, id), id]));
  return !text.includes('\n\n') ? [] : text.slice(text.indexOf('\n\n') + 2).split(/(?<=\n)/).map(line => names.get(line) ?? `fill-${line.split(' ')[1].split('/')[1]}-${Buffer.from(line.trimEnd().split(' ')[2], 'base64')[4]}`);
}
export const policyOf = (vector, lines, counting) => parseTlogPolicy(Buffer.from(lines.map(line =>
  line.replace(/<([a-z0-9-]+)>/g, (_, id) => vector.keys[id] ? verifierKey(vector.keys[id]) : policies.vkeys[id]) + '\n').join('')), counting);

// Each step lets one operation of a call take effect, such as "a read" or "a replace", with
// an optional fault. "a finish" does all operations that are left, and "time 5" sets the
// clock. A call that has operations left at the end is stopped.
export async function runCase(vector, item) {
  const counting = countingForCase(item.id), policy = policyOf(vector, item.policy, counting), pending = {}, answers = {}, writes = [];
  let stored = noteOf(vector, item.stored), time = item.at ?? vector.at;
  const storeOf = id => {
    const wait = (kind, effect) => new Promise((resolve, reject) => { pending[id] = { kind, effect, resolve, reject }; });
    return {
      read: () => wait('read', fault => {
        if (fault === 'throw') throw new Error('store');
        return fault === 'bytes' ? Buffer.from(stored) : fault === 'no-value' ? undefined : stored;
      }),
      replace: (previous, next) => wait('replace', fault => {
        if (fault === 'throw') throw new Error('store');
        if (fault === 'no-value') return undefined;
        const same = stored === previous;
        if (same) { stored = next; writes.push({ by: id, sha256: sha(next) }); }
        if (fault === 'write-then-throw') throw new Error('store');
        return fault === 'write-then-one' ? 1 : same;
      }),
    };
  };
  for (const [id, { note, attempts }] of Object.entries(item.calls)) {
    answers[id] = null;
    publishForCase(item.id, noteOf(vector, note), policy, { clock: () => time, ...(attempts && { attempts }) }, storeOf(id)).then(result => {
      const { checkpoint, comparedWithStored, ...rest } = removeCountMarker(result, counting);
      if (comparedWithStored !== false) throw new Error('unexpected comparison');
      return { checkpoint: sha(checkpoint), ...rest };
    }, error => {
      if (typeof error.code !== 'string') throw error;
      if (error.message !== error.code || 'cause' in error) throw new Error('error with other content');
      return { code: error.code };
    }).then(answer => { answers[id] = answer; }, error => { answers[id] = { broken: error }; });
  }
  await settle();
  const act = async (id, fault) => {
    const call = pending[id];
    delete pending[id];
    try { call.resolve(call.effect(fault)); } catch (error) { call.reject(error); }
    await settle();
  };
  for (const step of item.steps) {
    const [id, kind, fault] = step.split(' ');
    if (id === 'time') { time = Number(kind); continue; }
    if (kind === 'finish' ? !pending[id] : pending[id]?.kind !== kind) throw new Error(`${item.id}: "${step}" finds ${pending[id]?.kind ?? 'no operation'} ${JSON.stringify(answers[id])}`);
    await act(id, fault);
    if (kind === 'finish') while (pending[id]) await act(id);
  }
  for (const answer of Object.values(answers)) if (answer?.broken) throw answer.broken;
  return { outcome: { answers, writes, final: stored === null ? null : { sha256: sha(stored), lines: namesOf(vector, stored) } }, stored, policy };
}

export const expectedOf = ({ answers }) => Object.values(answers).map(answer => answer === null ? 'STOPPED'
  : answer.code ?? `${answer.published ? 'PUBLISHED' : 'KEPT'}_${answer.quorumMet ? 'MET' : 'UNMET'}`).join('_AND_');
