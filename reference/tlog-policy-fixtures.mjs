// Expands the compact policy and note descriptions of vectors/tlog-policy.json.
// Used by the vector builder and the Node test only.
import { createHash } from 'node:crypto';
import { signedNoteKeyID } from './c2sp-key-id.mjs';

const shake = (label, length) => createHash('shake256', { outputLength: length }).update(label).digest();
function fillerVkey(kind, index) {
  const name = `filler-${kind}-${index}.example`;
  const type = Buffer.from([kind === 'log' ? 0x01 : 0x06]);
  const raw = shake(name, kind === 'log' ? 32 : 1312);
  return `${name}+${signedNoteKeyID(name, type, raw).toString('hex')}+${Buffer.concat([type, raw]).toString('base64')}`;
}
const range = count => Array.from({ length: count }, (_, index) => index);

// Strings hold one character per octet. `<id>` stands for a listed verifier key.
export function expandPolicy(vkeys, { lines, end = '\n', padTo }) {
  const text = lines.flatMap(line => {
    if (typeof line === 'string') return [line.replace(/<([a-z0-9-]+)>/g, (_, id) => vkeys[id])];
    if (line.fillLogs) return range(line.fillLogs).map(index => `log ${fillerVkey('log', index)}`);
    if (line.fillWitnesses) return range(line.fillWitnesses).map(index => `witness fill${index} ${fillerVkey('witness', index)}`);
    return range(line.chain).map(index => `group chain${index} all ${index === 0 ? line.first : `chain${index - 1}`}`);
  }).join('\n') + end;
  const padding = padTo === undefined ? '' : '#'.padEnd(padTo - text.length - 1, 'x') + '\n';
  return Buffer.from(text + padding, 'latin1');
}

export function expandNote(vector, { body, lines, unknownLines = 0 }) {
  const unknown = range(unknownLines).map(index => `\u2014 unknown-${index}.example AAAAAAA=\n`);
  return `${vector.bodies[body]}\n${lines.map(id => vector.lines[id]).join('')}${unknown.join('')}`;
}

export function describeResult(result) {
  const witness = item => ({ name: item.name.toString('latin1'), keyName: item.keyName, algorithm: item.algorithm,
    timestamp: Number(item.timestamp), ...(item.reason ? { reason: item.reason } : {}) });
  return { origin: result.origin, size: Number(result.size), rootHex: result.root.toString('hex'),
    quorum: result.quorum.toString('latin1'), quorumNone: result.quorumNone,
    logs: result.logs.map(({ keyName, algorithm }) => ({ keyName, algorithm })),
    witnesses: result.witnesses.map(witness), notCounted: result.notCounted.map(witness) };
}
