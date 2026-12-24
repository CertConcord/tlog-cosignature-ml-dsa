// Runs the cases of vectors/commit-then-sign.json with a scripted memory store and scripted
// signers. Used by the vector builder and the Node test only. The store is not durable.
import { readFileSync } from 'node:fs';
import { commitThenSign } from './add-checkpoint-commit.mjs';
import { publicKeyOf } from './add-checkpoint-commit-fixtures.mjs';
import { sha } from './checkpoint-follow-fixtures.mjs';

export const sourcePath = 'vectors/add-checkpoint-commit.json';
export const source = JSON.parse(readFileSync(new URL(`../${sourcePath}`, import.meta.url)));
const settle = () => new Promise(resolve => setImmediate(resolve));
const same = (a, b) => a === null || b === null ? a === b
  : a.origin === b.origin && a.size === b.size && a.timestamp === b.timestamp && a.root.equals(b.root);
const report = ({ origin, size, root, timestamp }) => ({ origin, size: String(size), rootHex: root.toString('hex'), timestamp: String(timestamp) });

// The rule for `publish`: a note never replaces one of a larger size or a later time.
export const takesNote = (stored, record) => !stored || stored.size <= record.size && stored.timestamp <= record.timestamp;

// All requests start together. Each step sets the clock, or lets one call of one request
// take effect: "a read", "a replace", "a sign", "a sign-old", "a publish", with an optional
// fault as third word. The read after the last signature is a "read" too. `signer(key,
// input)` gives the ID of a stored line and its signature.
export async function runCase(vector, item, signer) {
  let time = source.at;
  const states = new Map(), notes = new Map(), writes = [], signed = [], published = [], calls = [], answers = {}, pending = {};
  for (const [checkpoint, at] of item.initial) {
    const { origin, size, rootHex } = source.checkpoints[checkpoint];
    states.set(origin, { origin, size: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp: BigInt(at) });
  }
  const wait = (id, kind, effect) => new Promise((resolve, reject) => { pending[id] = { kind, effect, resolve, reject }; });
  const storeOf = id => ({
    read: origin => wait(id, 'read', fault => {
      if (fault === 'throw') throw new Error('store');
      return states.get(origin) ?? null;
    }),
    replace: (origin, previous, record) => wait(id, 'replace', fault => {
      if (fault === 'throw') throw new Error('store');
      if (Object.keys(record).join() !== 'origin,size,root,timestamp') throw new Error('unexpected record');
      if (!same(states.get(origin) ?? null, previous)) return false;
      states.set(origin, record);
      writes.push({ by: id, ...report(record) });
      if (fault === 'write-then-throw') throw new Error('store');
      return true;
    }),
    publish: (origin, record, note) => wait(id, 'publish', fault => {
      if (fault === 'throw') throw new Error(note);
      const stored = takesNote(notes.get(origin), record);
      if (stored) notes.set(origin, record);
      published.push({ by: id, ...report(record), noteSha256: sha(note), stored });
      return fault === 'write-then-one' ? 1 : stored;
    }),
  });
  const witness = vector.keys.witness;
  const lineID = line => Object.keys(vector.lines).find(key => vector.lines[key].text === line) ?? line;
  for (const [id, { request, attempts, bothKeys }] of Object.entries(item.requests)) {
    const sign = (key, kind) => input => wait(id, kind, fault => {
      if (fault === 'fail') throw new Error('signer');
      const made = signer(key, input);
      signed.push({ by: id, line: made.id });
      if (fault === 'sign-then-fail') throw new Error('signer');
      if (fault === 'short') return made.signature.subarray(1);
      if (fault === 'string') return made.signature.toString('base64');
      return fault?.startsWith('other:') ? signer(key, null, fault.slice(6)).signature : made.signature;
    });
    calls.push(commitThenSign(Buffer.from(source.requests[request].text), {
      name: witness.name, publicKey: publicKeyOf(witness), clock: () => time, sign: sign('witness', 'sign'), ...(attempts && { attempts }),
      logKeys: origin => origin.startsWith('log.example/') ? [{ name: origin, publicKey: publicKeyOf(source.keys.log) }] : null,
      ...(bothKeys && { previousKey: { publicKey: publicKeyOf(vector.keys['witness-old']), sign: sign('witness-old', 'sign-old') } }),
    }, storeOf(id)).then(({ status, body, contentType, noteStored, ...rest }) => {
      if (Object.keys(rest).length || (noteStored === undefined) !== (status !== 200)) throw new Error('unexpected fields');
      return { status, ...(contentType && { contentType }), ...(status === 200
        ? { lines: body.split(/(?<=\n)/).map(lineID), noteStored } : { body }) };
    }, error => {
      if (typeof error.code !== 'string') throw error;
      // An error has its code only.
      if (error.message !== error.code || Object.keys(error).join() !== 'code' || 'cause' in error) throw new Error('error with other content');
      return { code: error.code };
    }).then(answer => { answers[id] = answer; }));
  }
  await settle();
  for (const step of item.steps) {
    const [id, kind, fault] = step.split(' ');
    if (id === 'time') { time = Number(kind); continue; }
    const call = pending[id];
    delete pending[id];
    if (call?.kind !== kind) throw new Error(`${item.id}: "${step}" finds ${call?.kind ?? 'no call'} ${JSON.stringify(answers)}`);
    try { call.resolve(call.effect(fault)); } catch (error) { call.reject(error); }
    await settle();
  }
  // A request without an answer waits for a signer or the store at the end of the script.
  for (const id of Object.keys(item.requests)) answers[id] ??= { waiting: pending[id]?.kind };
  return { answers: Object.fromEntries(Object.keys(item.requests).map(id => [id, answers[id]])), writes, signed, published };
}

const text = ({ code, status, body, waiting }) => code ?? (waiting ? `WAITING_${waiting}` : `${status}${status === 409 ? '_' + body.trim() : ''}`);
export const expectedOf = ({ answers }) => Object.values(answers).map(text).join('_AND_');
