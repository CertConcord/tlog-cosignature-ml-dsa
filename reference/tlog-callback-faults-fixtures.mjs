// Runs one case of vectors/tlog-callback-faults.json: a call of commitAppend or appendEntries in
// which a getter, a value or a callback is at fault. Every case ends before a signer is called.
// Used by the vector builder and the Node test only.
import { publicKeyOf } from './tlog-commit-fixtures.mjs';
import { thrownValues } from './tlog-commit-publish-cause-fixtures.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { appendEntries } from './tlog-tiles.mjs';

export { thrownValues };

// The values of the wrong type or range, by their name in a case. Each call makes a new value.
export const wrongValues = {
  number: () => 5, 'empty-text': () => '', text: () => 'wrong', 'time-as-text': () => '1700000300', true: () => true, null: () => null, undefined: () => undefined,
  zero: () => 0, seventeen: () => 17, negative: () => -1, fraction: () => 1.5, object: () => ({}),
  'proxy-of-bytes': () => new Proxy(Buffer.from('entry'), {}), 'array-like': () => ({ 0: Buffer.from('entry'), length: 1 }),
  'string-object': () => new String('tile/0/000.p/3'), bytes: () => Buffer.from('tile/0/000.p/3'),
};

const stateOf = value => value && { size: String(value.size), rootHex: value.root.toString('hex') };
const members = value => value !== null && typeof value === 'object' ? JSON.stringify(Reflect.ownKeys(value).map(name => [name, name === 'stack' ? null : value[name]])) : null;

export async function runCase(vector, item) {
  const { function: target, state: given, count, repeat, fault } = item;
  const key = publicKeyOf(vector.keys.new), calls = [], thrown = [], forbidden = [];
  const entryAt = i => Buffer.from(`${vector.recordPrefixAscii}${i}`);
  const treeOf = size => appendEntries({ size: 0n, root: Buffer.from(vector.emptyRootHex, 'hex') }, Array.from({ length: Number(size) }, (_, i) => entryAt(i)), new Map());
  const made = treeOf(given.size), files = new Map(made.files.map(({ path, bytes }) => [path, bytes]));
  if (made.root.toString('hex') !== given.rootHex) throw new Error('another root of the state');
  let state = made.size === 0n ? null : { size: made.size, root: made.root, files: [] };

  const note = value => { thrown.push({ value, before: members(value) }); return value; };
  const raise = name => { throw note(thrownValues[name]()); };
  // Also seen if the caller of the function catches what is thrown here.
  const forbid = what => () => { forbidden.push(what); throw new Error(what); };

  const previous = !repeat || repeat.previous === null ? null : (({ size, root }) => ({ size, root }))(treeOf(repeat.previous));
  const first = repeat ? Number(previous?.size ?? 0n) : Number(made.size);
  let added = Array.from({ length: count }, (_, i) => entryAt(first + i));
  if (fault.at === 'entries') for (const bad of fault.bad) {
    if (bad.how === 'getter') Object.defineProperty(added, bad.index, { get: () => raise(bad.thrown) });
    else if (bad.how === 'hole') delete added[bad.index];
    // The view stays, and its buffer now belongs to another one.
    else if (bad.how === 'transferred') { added[bad.index] = new Uint8Array(5); added[bad.index].buffer.transfer(); }
    else added[bad.index] = bad.how === 'long' ? Buffer.alloc(bad.bytes) : wrongValues[bad.value]();
  }
  if (fault.at === 'array') added = fault.how === 'proxy' ? new Proxy(added, {}) : wrongValues[fault.value]();

  let settings = { origin: vector.origin, publicKey: key, sign: forbid('sign'), clock: () => vector.at, ...(repeat && { repeat: { previous } }) };
  if (fault.at === 'settings') {
    if (fault.thrown !== undefined) Object.defineProperty(settings, fault.member, { get: () => raise(fault.thrown) });
    else settings[fault.member] = fault.value === 'same-key' ? { publicKey: key, sign: forbid('previousKey.sign') } : wrongValues[fault.value]();
  }
  if (fault.at === 'settings-value') settings = wrongValues[fault.value]();
  if (fault.at === 'clock') settings.clock = () => {
    if (fault.how === 'throws') return raise(fault.thrown);
    if (fault.how === 'rejects') return Promise.reject(note(thrownValues[fault.thrown]()));
    if (fault.how === 'resolves') return Promise.resolve(vector.at);
    if (fault.how === 'thenable') return { then: forbid('then') };
    return wrongValues[fault.value]();
  };

  let damaged;
  if (fault.at === 'files') {
    let list = [0, 1].map(() => ({ path: 'tile/0/000.p/3', bytes: Buffer.alloc(96) }));
    if (fault.how === 'hole') delete list[fault.index];
    else if (fault.how === 'proxy') list = new Proxy(list, {});
    else list[fault.index].path = wrongValues[fault.value]();
    damaged = { size: made.size, root: made.root, files: list };
  }
  const named = (name, effect) => async (...values) => { calls.push(name); return effect(...values); };
  const store = {
    read: named('read', () => damaged ?? state),
    readFile: named('readFile', path => files.get(path) ?? null),
    replace: named('replace', (from, next) => {
      if (from?.size !== state?.size || from && !from.root.equals(state.root)) return false;
      state = next;
      return true;
    }),
    writeFile: named('writeFile', (path, bytes) => { files.set(path, bytes); return true; }),
    publish: named('publish', forbid('publish')),
  };

  let error;
  try {
    if (target === 'appendEntries') appendEntries({ size: made.size, root: made.root }, added, files);
    else await commitAppend(added, settings, store);
  } catch (caught) { error = caught; }
  if (forbidden.length > 0) throw new Error(`called: ${forbidden}`);
  if (error === undefined) throw new Error('no error');
  if (!(error instanceof Error) || typeof error.code !== 'string' || error.message !== error.code) throw error;
  if ('cause' in error || thrown.some(({ value }) => Object.is(error, value))) throw new Error('the error holds or is the thrown value');
  if (thrown.some(({ value, before }) => members(value) !== before)) throw new Error('the thrown value was changed');
  const { code, entries, previous: from, size, index, ...rest } = error;
  if (Object.keys(rest).length > 0) throw new Error('error with other content');
  if (from && (from === previous || from.root === previous.root)) throw new Error('previous is not a copy');
  return { expected: code, ...('entries' in error && { entries }), ...('previous' in error && { previous: stateOf(from) }),
    ...('size' in error && { size: String(size) }), ...('index' in error && { index: String(index) }), calls };
}
