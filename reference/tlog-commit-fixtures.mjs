// Runs the cases of vectors/tlog-commit.json, vectors/tlog-commit-previous-key.json,
// vectors/tlog-commit-repeat.json, vectors/tlog-commit-record.json,
// vectors/tlog-commit-late-signature.json and vectors/tlog-commit-removed-file.json with a
// scripted memory store. Used by the vector builders and the Node tests only. The store is not
// durable.
import { createPublicKey } from 'node:crypto';
import { sha } from './checkpoint-follow-fixtures.mjs';
import { emptyTreeHash } from './consistency.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { appendEntries } from './tlog-tiles.mjs';

export const publicKeyOf = key => createPublicKey({ key: Buffer.from(key.spkiHex, 'hex'), format: 'der', type: 'spki' });
const settle = () => new Promise(resolve => setImmediate(resolve));
const same = (a, b) => a === null || b === null ? a === b : a.size === b.size && a.root.equals(b.root);
const flip = (bytes, at = 0) => { const copy = Buffer.from(bytes); copy[at] ^= 1; return copy; };

export const entriesOf = (prefix, count) => Array.from({ length: count }, (_, i) => Buffer.from(`${prefix}${i}`));
export const callEntries = (vector, item, id) => {
  const { count, as = id, changed } = item.calls[id];
  return entriesOf(`${vector.recordPrefixAscii}${as}-`, count).map((entry, i) => i === changed ? Buffer.from(`${entry}x`) : entry);
};
export const oldEntries = (vector, item, other = false) => entriesOf(`${vector.recordPrefixAscii}${other ? 'other' : 'old'}-`, item.initial ?? 0);
const treeOf = entries => appendEntries({ size: 0n, root: emptyTreeHash }, entries, new Map());

// The wrong states that a step can make `read` return.
const damaged = {
  'short-root': state => ({ ...state, root: state.root.subarray(1) }),
  'number-size': state => ({ ...state, size: Number(state.size) }),
  'zero-size-other-root': state => ({ ...state, size: 0n }),
  'no-files': ({ size, root }) => ({ size, root }),
  'bad-path': state => ({ ...state, files: [{ path: '../checkpoint', bytes: Buffer.alloc(32) }] }),
  'no-value': () => undefined,
  'no-state': () => null,
  smaller: state => ({ ...state, size: state.size - 1n }),
  'other-root': state => ({ ...state, root: flip(state.root) }),
};

// All calls start together. Each step sets the clock, replaces the state from outside, or
// lets one operation of one call take effect: "a read", "a readFiles", "a replace",
// "a writeFile", "a sign", "a publish", with an optional fault as third word. "readFiles"
// is every file that is read in a row, "writeFiles" every one that is written in a row, and
// "a finish" is all that is left of a call. A call without further steps has stopped.
// `signer(input, key)` gives the signature octets of a log key. A call with `keys: ['new',
// 'old']` has `vector.keys.new` as its key and `vector.keys.old` as `previousKey`, whose
// signature is the operation "a signPrevious". `notes` has each published checkpoint.
//
// A call with `repeats: 'a'` starts at the step "b start", with the `previous` of the error of
// call a, or with its own `previous`. The fault "late" of a replace throws, and its write takes
// effect at the step "a late". "change" flips a bit of the file at a path, in its first byte
// or at the given one, and "remove" removes the file. The `previous` of each error is compared
// with the state from which the last replace of the call started. It is in the answers if
// `vector.answersHavePrevious` is true.
//
// A call with `record: true` has the setting `record`, whose operation is "a record". It keeps
// the last state for the entries of the call. A call with `restarts: true` starts at its step
// from the state that is kept for its entries, or as a new call if there is none.
//
// The state is read again after the last signature. This is a step of its own if
// `vector.readsAfterSignature` is true. Otherwise it takes effect with the signature. It is also
// read again if a file is missing. This is a step of its own if `vector.readsAfterMissingFile` is
// true. The fault "full" of a readFile gives the full file in place of the partial one.
export async function runCase(vector, item, signer) {
  let time = vector.at;
  const old = item.initial === null ? null : treeOf(oldEntries(vector, item));
  let state = old && { size: old.size, root: old.root, files: [] }, published = null;
  const kept = {}, late = {}, started = {}, errors = {}, causes = {}, stateOf = value => value && { size: String(value.size), rootHex: value.root.toString('hex') };
  const files = new Map(old?.files.map(({ path, bytes }) => [path, bytes])), events = [], pending = {}, answers = {}, notes = [];
  for (const path of item.damagedFiles ?? []) files.set(path, flip(files.get(path)));
  const storeOf = id => {
    let signed = false, missed = false;
    const lastKey = item.calls[id].keys?.length === 2 ? 'signPrevious' : 'sign';
    const wait = (kind, effect) => new Promise((resolve, reject) => { pending[id] = { kind, effect, resolve, reject }; });
    // `effect` changes the store unless the fault prevents it, and gives the result.
    const write = (kind, effect) => wait(kind, fault => {
      if (fault === 'throw') throw new Error('store');
      if (fault === 'no-value') return undefined;
      if (fault === 'false') return false;
      if (fault === 'late') { late[id] = effect; throw new Error('store'); }
      const result = effect();
      if (fault === 'write-then-throw') throw new Error('store');
      return fault === 'write-then-one' ? 1 : result;
    });
    return {
      read: () => {
        const again = missed && !vector.readsAfterMissingFile;
        missed = false;
        return again || signed && !vector.readsAfterSignature ? Promise.resolve(state) : wait('read', fault => {
          if (fault === 'throw') throw new Error('store');
          return fault ? damaged[fault](state) : state;
        });
      },
      readFile: path => wait('readFile', fault => {
        if (fault === 'throw') throw new Error('store');
        const bytes = fault === 'missing' ? null : files.get(fault === 'full' ? path.replace(/\.p\/.*/, '') : path) ?? null;
        missed ||= bytes === null;
        return bytes;
      }),
      replace: (previous, next) => {
        if (previous?.size !== next.size) started[id] = stateOf(previous);
        return write('replace', () => {
          if (!same(state, previous)) return false;
          state = next;
          events.push(`${id} replace ${next.size} ${next.root.toString('hex')} ${next.files.length}`);
          return true;
        });
      },
      record: previous => write('record', () => {
        kept[item.calls[id].as ?? id] = previous;
        events.push(`${id} record ${previous ? `${previous.size} ${previous.root.toString('hex')}` : 'none'}`);
        return true;
      }),
      writeFile: (path, bytes) => write('writeFile', () => {
        files.set(path, bytes);
        events.push(`${id} write ${path} ${sha(bytes)}`);
        return true;
      }),
      publish: (next, checkpoint) => write('publish', () => {
        if (published && (published.size > next.size || published.timestamp > next.timestamp)) return false;
        published = { ...next, checkpoint };
        notes.push(checkpoint);
        events.push(`${id} publish ${next.size} ${next.timestamp}`);
        return true;
      }),
      signWith: (kind, key) => input => wait(kind, fault => {
        if (fault === 'throw') throw new Error('signer');
        signed = kind === lastKey;
        const { id: checkpoint, signature } = signer(input, key);
        events.push(`${id} ${kind} ${checkpoint}`);
        return fault === 'short' ? signature.subarray(1) : fault === 'changed' ? flip(signature) : signature;
      }),
    };
  };
  const start = id => {
    const { attempts, keys: [key, previous] = [], repeats: other, previous: given, as = id, record: recorded, restarts } = item.calls[id];
    const repeats = restarts ? as in kept : other;
    const from = given ? { size: BigInt(given.size), root: Buffer.from(given.rootHex, 'hex') } : restarts ? kept[as] : errors[other]?.previous;
    if (repeats) started[id] = stateOf(from);
    const { signWith, record, ...store } = storeOf(id), keyOf = name => publicKeyOf(name ? vector.keys[name] : vector.key);
    commitAppend(callEntries(vector, item, id), { origin: vector.origin, publicKey: keyOf(key), sign: signWith('sign', key), clock: () => time,
      ...(previous && { previousKey: { publicKey: keyOf(previous), sign: signWith('signPrevious', previous) } }),
      ...(attempts && { attempts }), ...(repeats && { repeat: { previous: from } }), ...(recorded && { record }) }, store).then(({ size, root, checkpoint, published: stored, ...rest }) => {
      if (Object.keys(rest).length) throw new Error('unexpected fields ' + Object.keys(rest));
      return { size: String(size), rootHex: root.toString('hex'), checkpoint, published: stored };
    }, error => {
      if (typeof error.code !== 'string') throw error;
      const { code, entries, size, path, index, previous: tried, ...rest } = error;
      if ('previous' in error !== (entries === 'UNKNOWN') || JSON.stringify(stateOf(tried)) !== JSON.stringify(entries === 'UNKNOWN' ? started[id] : undefined)) throw new Error('wrong previous state');
      errors[id] = error;
      if (error.message !== code || Object.keys(rest).some(name => name !== 'cause') || JSON.stringify(Object.keys(causes[id] ?? {})) !== JSON.stringify(Object.keys(rest)) || rest.cause !== causes[id]?.cause)
        throw new Error('error with other content');
      return { code, entries, ...(size !== undefined && { size: String(size) }), ...(path && { path }), ...(index !== undefined && { index: String(index) }),
        ...(vector.answersHavePrevious && 'previous' in error && { previous: stateOf(tried) }) };
    }).then(answer => { answers[id] = answer; }, error => { answers[id] = { broken: error }; });
  };
  for (const id of Object.keys(item.calls)) if (!item.calls[id].repeats && !item.calls[id].restarts) start(id);
  await settle();
  const act = async (id, fault) => {
    const call = pending[id];
    delete pending[id];
    try { call.resolve(call.effect(fault)); } catch (error) {
      // Only what `publish` throws is in the error of the call.
      if (call.kind === 'publish') causes[id] = { cause: error };
      call.reject(error);
    }
    await settle();
  };
  for (const step of item.steps) {
    const [id, kind, fault] = step.split(' ');
    if (id === 'time') { time = Number(kind); continue; }
    if (id === 'change') { files.set(kind, flip(files.get(kind), Number(fault ?? 0))); continue; }
    if (id === 'remove') { files.delete(kind); continue; }
    if (kind === 'start') { start(id); await settle(); continue; }
    if (kind === 'late') { late[id](); continue; }
    if (id === 'outside') {
      const { size, root } = treeOf(oldEntries(vector, item, true));
      state = { size, root, files: [] };
      continue;
    }
    const wanted = { readFiles: 'readFile', writeFiles: 'writeFile' }[kind] ?? kind;
    if (kind === 'finish' ? !pending[id] : pending[id]?.kind !== wanted) throw new Error(`${item.id}: "${step}" finds ${pending[id]?.kind ?? 'no operation'} ${JSON.stringify(answers[id])}`);
    await act(id, fault);
    if (kind !== wanted) while (pending[id]?.kind === wanted) await act(id);
    if (kind === 'finish') while (pending[id]) await act(id);
  }
  for (const { broken } of Object.values(answers)) if (broken) throw broken;
  const ordered = Object.fromEntries(Object.keys(item.calls).map(id => [id, answers[id] ?? null]));
  return { outcome: { answers: ordered, events }, files, notes };
}

const text = answer => answer === null ? 'STOPPED' : !answer.code ? `${answer.published ? 'PUBLISHED' : answer.checkpoint ? 'SIGNED' : 'UNSIGNED'}_${answer.size}`
  : `${answer.code}_${answer.entries}${answer.size ? '_' + answer.size : ''}`;
export const expectedOf = ({ answers }) => Object.values(answers).map(text).join('_AND_');

// The IDs of the lines of a checkpoint whose keys are in `vector.keys`.
export function linesOf(vector, { size, rootHex }, note) {
  const text = Object.fromEntries(Object.entries(vector.lines).map(([id, line]) => [line.text, id]));
  const body = `${vector.origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n\n`;
  const ids = note.slice(body.length).match(/[^\n]*\n/g).map(line => text[line]);
  if (!note.startsWith(body) || ids.some(id => !id || vector.lines[id].size !== size || vector.lines[id].rootHex !== rootHex)) throw new Error('unplanned checkpoint');
  return ids;
}

// Calls `commitAppend` with two keys that sign nothing, and a store whose `read` fails.
export async function runSettingsCase(vector, { origin, publicKey, previousKey }, vectors) {
  const calls = [], unused = name => async () => { calls.push(name); throw new Error(name); };
  const keyOf = ({ vector: path, key }) => publicKeyOf((path ? vectors[path] : vector).keys[key]);
  const store = Object.fromEntries(['read', 'readFile', 'replace', 'writeFile', 'publish'].map(name => [name, unused(name)]));
  try {
    await commitAppend([Buffer.from('entry')], { origin, publicKey: keyOf(publicKey), sign: unused('sign'), clock: () => vector.at,
      previousKey: { publicKey: keyOf(previousKey), sign: unused('signPrevious') } }, store);
  } catch ({ code, entries }) { return { expected: `${code}_${entries}`, calls }; }
  throw new Error('no error');
}
