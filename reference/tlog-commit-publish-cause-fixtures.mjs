// Runs the cases of vectors/tlog-commit-publish-cause.json: calls of commitAppend whose
// `publish` or another callback fails. Used by the vector builder and the Node test only.
import { noteOf, policyOf, sha } from './checkpoint-follow-fixtures.mjs';
import { publicKeyOf } from './tlog-commit-fixtures.mjs';
import { commitAppend } from './tlog-commit.mjs';
import { publishForCase } from './superseded-fixtures.mjs';
import { appendEntries } from './tlog-tiles.mjs';

// What a callback throws, by its name in a case. Each call makes a new value.
export const thrownValues = {
  error: () => new Error('disk'),
  'frozen-error': () => Object.freeze(new Error('disk')),
  'error-with-own-members': () => Object.assign(new Error('disk'), { code: 'MINE', entries: 'MINE', size: 'MINE', previous: 'MINE', cause: 'MINE' }),
  'object-without-prototype': () => Object.freeze(Object.create(null)),
  text: () => 'disk', 'empty-text': () => '', zero: () => 0, true: () => true, null: () => null, undefined: () => undefined,
};
const returnedValues = { one: 1, 'text-true': 'true', undefined, null: null, object: { published: true }, 'promise-of-one': Promise.resolve(1), true: true, false: false };
const flip = bytes => { const copy = Buffer.from(bytes); copy[0] ^= 1; return copy; };
const stateOf = value => value && { size: String(value.size), rootHex: value.root.toString('hex') };
const members = value => value !== null && typeof value === 'object' ? JSON.stringify(Reflect.ownKeys(value).map(name => [name, name === 'stack' ? null : value[name]])) : null;

// The error of publishCheckpoint, or the name of the value in the case.
function describe({ value, name, before }) {
  if (name !== undefined) {
    if (members(value) !== before) throw new Error('the thrown value was changed');
    return { thrown: name };
  }
  const { code, fault, path, evidence } = value;
  return { code, ...(fault !== undefined && { fault }), ...(path !== undefined && { path }),
    ...(evidence && { evidence: { storedSha256: sha(evidence.storedNote), receivedSha256: sha(evidence.receivedNote),
      computedRootHex: evidence.computedRoot?.toString('hex') ?? null, proof: evidence.proof.map(hash => hash.toString('hex')) } }) };
}

// The calls run one after the other. `fault` of a call names the callback that throws at its
// first use, and the value. With "written", `replace` stores the state before it throws. The
// `publish` of the case has the same form for every call. `signer(input)` gives the signature.
// `errors` has the error of each call, or null.
export async function runCase(vector, item, signer) {
  const files = new Map(), errors = [], answers = [], key = publicKeyOf(vector.keys.new);
  const grow = (state, count) => appendEntries(state, Array.from({ length: count }, (_, i) => Buffer.from(`${vector.recordPrefixAscii}${Number(state.size) + i}`)), files);
  const empty = { size: 0n, root: Buffer.from(vector.emptyRootHex, 'hex') };
  let state = null, published = item.published && noteOf(vector, item.published), previous;
  if (item.initial > 0) {
    const { size, root, files: made } = grow(empty, item.initial);
    state = { size, root, files: [] };
    for (const { path, bytes } of made) files.set(path, bytes);
  }
  if (item.published?.damaged) published = published.slice(0, -1);
  for (const call of item.calls) {
    const { count, repeats, record } = call, thrown = [];
    const start = repeats ? previous : state && { size: state.size, root: state.root };
    const entries = Array.from({ length: count }, (_, i) => Buffer.from(`${vector.recordPrefixAscii}${Number(start?.size ?? 0n) + i}`));
    let open = call.fault;
    const raise = name => { const value = thrownValues[name](); thrown.push({ value, name, before: members(value) }); throw value; };
    const fails = (kind, effect) => (...values) => {
      if (open?.callback !== kind) return effect(...values);
      const { value, written } = open;
      open = undefined;
      if (written) effect(...values);
      return raise(value);
    };
    const readFile = fails('readFile', async path => files.get(path) ?? null);
    const { throws, rejects, returns, checkpoint } = item.publish;
    const publish = async (_, note) => {
      const { tile = {}, withoutTiles, readFails, replaceFails, clockFails } = checkpoint;
      const clock = () => { if (clockFails) throw Object.assign(new Error('clock'), { code: 'TLOG_PUBLISH_ROOT' }); return vector.at; };
      const readTile = async path => {
        if (tile.fails === path) throw new Error('disk');
        if (tile.absent === path) return null;
        return tile.flip === path ? flip(await readFile(path)) : readFile(path);
      };
      try {
        const answer = await publishForCase(item.id, note, policyOf(vector, item.policy), { clock, ...(!withoutTiles && { readTile }) }, {
          read: async () => { if (readFails) throw new Error('disk'); return published; },
          replace: async (_, next) => { if (replaceFails) throw new Error('disk'); published = next; return true; },
        });
        return answer.published;
      } catch (value) { thrown.push({ value }); throw value; }
    };
    const store = {
      read: fails('read', async () => state),
      readFile,
      replace: fails('replace', async (from, next) => {
        if (from?.size !== state?.size || from && !from.root.equals(state.root)) return false;
        state = next;
        return true;
      }),
      writeFile: fails('writeFile', async (path, bytes) => { files.set(path, bytes); return true; }),
      publish: checkpoint ? publish : returns ? () => returnedValues[returns] : rejects ? async () => raise(rejects) : () => raise(throws),
    };
    try {
      const { size, root, checkpoint: note, published: stored } = await commitAppend(entries, { origin: vector.origin, publicKey: key,
        sign: fails('sign', signer), clock: fails('clock', () => vector.at),
        ...(repeats && { repeat: { previous } }), ...(record && { record: fails('record', async () => true) }) }, store);
      errors.push(null);
      answers.push({ expected: stored ? 'PUBLISHED' : 'KEPT', ...stateOf({ size, root }), noteSha256: sha(note) });
    } catch (error) {
      if (!(error instanceof Error) || typeof error.code !== 'string' || error.message !== error.code || error === thrown[0]?.value) throw error;
      const { code, entries: committed, size, path, previous: from, ...rest } = error;
      if (Object.keys(rest).some(name => name !== 'cause')) throw new Error('error with other content');
      previous = from;
      errors.push(error);
      const [last] = thrown;
      if ('cause' in error && !(last && Object.is(error.cause, last.value))) throw new Error('another cause');
      if (last?.name !== undefined) describe(last);
      answers.push({ expected: code, entries: committed, ...(size !== undefined && { size: String(size) }), ...(path !== undefined && { path }),
        ...('previous' in error && { previous: stateOf(from) }), ...('cause' in error && { cause: describe(last) }) });
    }
  }
  return { outcome: { answers, state: stateOf(state), publishedSha256: published === null ? null : sha(published) }, errors };
}
export const expectedOf = ({ answers }) => answers.map(({ expected, entries }) => entries ? `${expected}_${entries}` : expected).join('_AND_');
