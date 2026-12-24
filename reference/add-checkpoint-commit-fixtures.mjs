// Runs the cases of vectors/add-checkpoint-commit.json with a scripted memory store. Used
// by the vector builder and the Node test only. The store is not durable.
import { createPublicKey } from 'node:crypto';
import { commitAddCheckpoint } from './add-checkpoint-commit.mjs';
import { sha } from './checkpoint-follow-fixtures.mjs';

export const publicKeyOf = key => createPublicKey({ key: Buffer.from(key.spkiHex, 'hex'), format: 'der', type: 'spki' });
const settle = () => new Promise(resolve => setImmediate(resolve));
const same = (a, b) => a === null || b === null ? a === b
  : a.origin === b.origin && a.size === b.size && a.timestamp === b.timestamp && a.root.equals(b.root);

// The wrong records that a step can make `read` return.
const damaged = {
  'other-origin': record => ({ ...record, origin: record.origin + '/other' }),
  'short-root': record => ({ ...record, root: record.root.subarray(1) }),
  'number-size': record => ({ ...record, size: Number(record.size) }),
  'zero-time': record => ({ ...record, timestamp: 0n }),
  'zero-size-other-root': record => ({ ...record, size: 0n }),
  'no-value': () => undefined,
};

// All requests start together. Each step sets the clock, or lets one store call of one
// request take effect: "a read", "b replace", with an optional fault as third word.
// `signer(key, input)` gives the signature octets of a witness key.
export async function runCase(vector, item, signer) {
  let time = vector.at;
  const states = new Map(), history = [], calls = {}, answers = {};
  for (const [checkpoint, at] of item.initial) {
    const { origin, size, rootHex } = vector.checkpoints[checkpoint];
    states.set(origin, { origin, size: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(at), monitorNote: '' });
  }
  const initial = new Map(states), pending = {}, signerCalls = {};
  const storeOf = id => {
    const wait = (kind, effect) => new Promise((resolve, reject) => { pending[id] = { kind, effect, resolve, reject }; });
    return {
      read: origin => wait('read', fault => {
        if (fault === 'throw') throw new Error('store');
        const record = (fault === 'old' ? initial : states).get(origin) ?? null;
        return fault in damaged ? damaged[fault](record) : record;
      }),
      replace: (origin, previous, record) => wait('replace', fault => {
        if (fault === 'throw') throw new Error('store');
        if (fault === 'no-value') return undefined;
        if (!same(states.get(origin) ?? null, previous)) return false;
        states.set(origin, record);
        history.push({ origin, size: String(record.size), rootHex: record.root.toString('hex'), timestamp: String(record.timestamp),
          monitorNoteSha256: sha(record.monitorNote) });
        if (fault === 'write-then-throw') throw new Error(record.monitorNote);
        return fault === 'write-then-one' ? 1 : true;
      }),
    };
  };
  const witness = vector.keys.witness;
  const lineID = line => Object.keys(vector.lines).find(id => vector.lines[id].text === line) ?? line;
  for (const [id, { request, attempts, bothKeys }] of Object.entries(item.requests)) {
    signerCalls[id] = 0;
    const sign = key => input => { signerCalls[id]++; return signer(key, input); };
    calls[id] = commitAddCheckpoint(Buffer.from(vector.requests[request].text), {
      name: witness.name, publicKey: publicKeyOf(witness), clock: () => time, sign: sign('witness'), ...(attempts && { attempts }),
      logKeys: origin => origin.startsWith('log.example/') ? [{ name: origin, publicKey: publicKeyOf(vector.keys.log) }] : null,
      ...(bothKeys && { previousKey: { publicKey: publicKeyOf(vector.keys['witness-old']), sign: sign('witness-old') } }),
    }, storeOf(id)).then(({ status, body, contentType, ...rest }) => {
      if (Object.keys(rest).length) throw new Error('unexpected fields ' + Object.keys(rest));
      return { status, ...(contentType && { contentType }), ...(status === 200
        ? { lines: body.split(/(?<=\n)/).map(lineID) } : { body }) };
    }, error => {
      if (typeof error.code !== 'string') throw error;
      // An error has its code only.
      if (error.message !== error.code || Object.keys(error).join() !== 'code' || 'cause' in error) throw new Error('error with other content');
      return { code: error.code };
    }).then(answer => { answers[id] = answer; });
  }
  await settle();
  for (const step of item.steps) {
    const [id, kind, fault] = step.split(' ');
    if (id === 'time') { time = Number(kind); continue; }
    const call = pending[id];
    delete pending[id];
    if (call?.kind !== kind) throw new Error(`${item.id}: "${step}" finds ${call?.kind ?? 'no store call'} ${JSON.stringify(answers)}`);
    try { call.resolve(call.effect(fault)); } catch (error) { call.reject(error); }
    await settle();
  }
  for (const id of Object.keys(item.requests)) if (!answers[id]) throw new Error(`${item.id}: ${id} has no answer, ${pending[id]?.kind}`);
  await Promise.all(Object.values(calls));
  return { answers: Object.fromEntries(Object.keys(item.requests).map(id => [id, answers[id]])), signerCalls, history };
}

const text = ({ code, status, body }) => code ?? `${status}${status === 409 ? '_' + body.trim() : ''}`;
export const expectedOf = ({ answers }) => Object.values(answers).map(text).join('_AND_');
