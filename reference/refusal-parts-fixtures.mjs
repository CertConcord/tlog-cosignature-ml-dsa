// Runs the cases of vectors/refusal-parts.json. A case has one call and its input.
// Used by the vector builder and the Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { parseAddCheckpointRequest, processMonitorCheckpoint } from './add-checkpoint.mjs';
import { mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { postSignSubtree } from './client.mjs';
import { subtreeInput } from './extension.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { runCase as runWhole } from './refusal-conditions-fixtures.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { publishForCase } from './superseded-fixtures.mjs';
import { formatTilePath } from './tlog-tiles.mjs';
import { assertCheckpointLogSignature, parseCheckpointEnvelope, verifySubtreeCheckpoint } from './transport.mjs';

const hex = text => Buffer.from(text, 'hex');
const keyOf = spkiHex => createPublicKey({ key: hex(spkiHex), format: 'der', type: 'spki' });
// The signed texts come from these merged vectors. add-checkpoint.json gives the exchange with a reply.
const paths = ['vectors/add-checkpoint.json', 'vectors/monitor-65-signatures.json', 'vectors/subtree-http.json'];
const files = paths.map(path => readFileSync(new URL('../' + path, import.meta.url)));
export const sourceVectors = Object.fromEntries(paths.map((path, index) => [path, createHash('sha256').update(files[index]).digest('hex')]));
const [, monitor, subtree] = files.map(bytes => JSON.parse(bytes));
const signed = hex(subtree.requests.valid.utf8Hex).toString().split('\n\n').slice(1).join('\n\n');
// The checks before the request text is read need a name and a key only.
const witness = { name: subtree.witness.name, publicKey: keyOf(subtree.witness.spkiHex), at: subtree.witness.at };

// The merged note has 64 log lines and one witness line. The policy lists the first logs of it.
const text = hex(monitor.monitor65Utf8Hex).toString(), cut = text.indexOf('\n\n') + 2, body = text.slice(0, cut), lines = text.slice(cut).split(/(?<=\n)/);
const witnessLine = lines.find(line => line.startsWith(`\u2014 ${monitor.witnessName} `)), logLines = lines.filter(line => line !== witnessLine);
const policyOf = count => parseTlogPolicy(Buffer.from([...logLines.slice(0, count).map((line, index) =>
  `log ${monitor.origin}+${Buffer.from(line.split(' ')[2], 'base64').subarray(0, 4).toString('hex')}+${Buffer.concat([hex('01'), hex(monitor.logSpkiHex[index]).subarray(-32)]).toString('base64')}\n`),
`witness w ${mlDsa87WitnessVerifierKey(monitor.witnessName, keyOf(monitor.witnessSpkiHex))}\nquorum w\n`].join('')));

const calls = {
  // A reply with a line before the good one.
  witnessReply: ({ before }) => runWhole({ call: 'postAddCheckpoint', before }),
  // These have a bad request, no log keys or both, so that a call that goes on sends nothing.
  postAddCheckpoint: ({ prefix, ...extra }) => postAddCheckpoint(prefix, 'x', { ...witness, ...extra }),
  postSignSubtree: ({ prefix }) => postSignSubtree(prefix, 'x', witness),
  getMonitorCheckpoint: ({ prefix, ...extra }) => getMonitorCheckpoint(prefix, 'log.example', { ...witness, ...extra }, null),
  verifySubtreeCheckpoint: extra => `size ${verifySubtreeCheckpoint(signed, { ...witness, ...extra }).size}`,
  verifyConsistency: input => runWhole({ call: 'verifyConsistency', ...input }),
  subtreeInput: ({ start, end }) => { subtreeInput({ name: 'witness.example', origin: 'log.example', start: BigInt(start), end: BigInt(end), root: Buffer.alloc(32) }); return 'ENCODED'; },
  formatTilePath: ({ level, index, width }) => formatTilePath({ level, index: BigInt(index), width }),
  parseCheckpointEnvelope: ({ text }) => `size ${parseCheckpointEnvelope(text).size}`,
  parseAddCheckpointRequest: ({ text }) => `old size ${parseAddCheckpointRequest(text).oldSize}`,
  assertCheckpointLogSignature: ({ text, name, keyIDHex }) => `size ${assertCheckpointLogSignature(text, { name, keyID: hex(keyIDHex) }).size}`,
  processMonitorCheckpoint: ({ note }) => `status ${processMonitorCheckpoint(`${'0'.repeat(64)}/checkpoint`, () => note).status}`,
  // Publishes the log lines of the listed logs over a note that has one log line and the witness line.
  async publishCheckpoint({ id, logs }) {
    const policy = policyOf(logs), first = body + logLines[0] + witnessLine;
    let stored = first;
    const { published } = await publishForCase(id, body + logLines.slice(0, logs).join(''), policy, { clock: () => monitor.at },
      { read: () => stored, replace: (previous, next) => { if (previous !== stored) return false; stored = next; return true; } });
    verifyCheckpointPolicy(stored, policy, { at: monitor.at });
    return `${published ? 'published' : 'kept'}, ${parseCheckpointEnvelope(stored).signatures.length} lines, ${stored === first ? 'unchanged' : 'changed'}`;
  },
};

export async function runCase({ call, ...input }) {
  try { return await calls[call](input); } catch (error) {
    if (typeof error?.code !== 'string') throw error;
    return error.code;
  }
}
