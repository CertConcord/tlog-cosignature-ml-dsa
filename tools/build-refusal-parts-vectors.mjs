// Freeze calls whose input only one part of a joined condition refuses, and good calls to compare.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { runCase, sourceVectors } from '../reference/refusal-parts-fixtures.mjs';

const http = 'http://127.0.0.1:1/', secret = 'http://:secret@127.0.0.1:1/', hash = '01'.repeat(32);
const note = (size, origin = 'log.example') => `${origin}\n${size}\n${Buffer.from(hash, 'hex').toString('base64')}\n\n\u2014 log.example AQIDBAA=\n`;
const cases = [
  ['add-prefix', 'ADD_CHECKPOINT_REQUEST', { call: 'postAddCheckpoint', prefix: http }],
  ['add-prefix-with-password-only', 'ADD_CHECKPOINT_HTTP_URL', { call: 'postAddCheckpoint', prefix: secret }],
  ['add-prefix-with-query', 'ADD_CHECKPOINT_HTTP_URL', { call: 'postAddCheckpoint', prefix: `${http}?a` }],
  ['add-prefix-with-fragment', 'ADD_CHECKPOINT_HTTP_URL', { call: 'postAddCheckpoint', prefix: `${http}#a` }],
  ['add-time-with-fraction', 'ADD_CHECKPOINT_TIME', { call: 'postAddCheckpoint', prefix: http, at: 1.5 }],
  ['add-future-skew-with-fraction', 'ADD_CHECKPOINT_TIME', { call: 'postAddCheckpoint', prefix: http, maxFutureSkew: 1.5 }],
  ['add-reply-with-bad-line-first', 'VERIFIED', { call: 'witnessReply', before: '\u2014 witness.example/response EC7*uLwAA\n' }],
  ['subtree-prefix', 'SUBTREE_REQUEST', { call: 'postSignSubtree', prefix: http }],
  ['subtree-prefix-with-password-only', 'SUBTREE_HTTP_URL', { call: 'postSignSubtree', prefix: secret }],
  ['monitor-prefix', 'MONITOR_POLICY', { call: 'getMonitorCheckpoint', prefix: http }],
  ['monitor-prefix-with-password-only', 'MONITOR_HTTP_URL', { call: 'getMonitorCheckpoint', prefix: secret }],
  ['monitor-time-with-fraction', 'MONITOR_TIME', { call: 'getMonitorCheckpoint', prefix: http, at: 1.5 }],
  ['monitor-future-skew-with-fraction', 'MONITOR_TIME', { call: 'getMonitorCheckpoint', prefix: http, maxFutureSkew: 1.5 }],
  ['subtree-checkpoint', 'size 14', { call: 'verifySubtreeCheckpoint' }],
  ['subtree-checkpoint-time-with-fraction', 'CHECKPOINT_TIME', { call: 'verifySubtreeCheckpoint', at: 1700000030.5 }],
  ['subtree-checkpoint-future-skew-with-fraction', 'CHECKPOINT_TIME', { call: 'verifySubtreeCheckpoint', maxFutureSkew: 1.5 }],
  ['consistency-of-one-tree', 'ACCEPTED', { call: 'verifyConsistency', oldSize: '2', newSize: '2', oldRootHex: hash, newRootHex: hash }],
  ['consistency-with-larger-old-size', 'REFUSED', { call: 'verifyConsistency', oldSize: '2', newSize: '1', oldRootHex: hash, newRootHex: hash }],
  ['signed-input', 'ENCODED', { call: 'subtreeInput', start: '1', end: '2' }],
  ['signed-input-with-end-before-start', 'SUBTREE_CONTEXT', { call: 'subtreeInput', start: '2', end: '1' }],
  ['tile-path', 'tile/0/000.p/2', { call: 'formatTilePath', level: 0, index: '0', width: 2 }],
  ['tile-path-width-with-fraction', 'TLOG_TILES_PATH', { call: 'formatTilePath', level: 0, index: '0', width: 1.5 }],
  ['checkpoint', 'size 1', { call: 'parseCheckpointEnvelope', text: note('1') }],
  ['checkpoint-size-with-leading-zero', 'SUBTREE_RANGE', { call: 'parseCheckpointEnvelope', text: note('01') }],
  ['checkpoint-cr-in-origin', 'CHECKPOINT_ENCODING', { call: 'parseCheckpointEnvelope', text: note('1', 'log\r.example') }],
  ['add-request', 'old size 0', { call: 'parseAddCheckpointRequest', text: `old 0\n\n${note('1')}` }],
  ['add-request-cr-after-old-size', 'ADD_CHECKPOINT_REQUEST', { call: 'parseAddCheckpointRequest', text: `old 0\r\n\n${note('1')}` }],
  ['log-signature', 'size 1', { call: 'assertCheckpointLogSignature', text: note('1'), name: 'log.example', keyIDHex: '01020304' }],
  ['log-signature-name-with-space', 'CHECKPOINT_LOG_KEY', { call: 'assertCheckpointLogSignature', text: note('1'), name: 'log example', keyIDHex: '01020304' }],
  ['monitor-note', 'status 200', { call: 'processMonitorCheckpoint', note: note('1') }],
  ['monitor-note-without-last-lf', 'MONITOR_POLICY', { call: 'processMonitorCheckpoint', note: note('1').slice(0, -1) }],
  ['publish-63-log-lines', 'published, 64 lines, changed', { call: 'publishCheckpoint', logs: 63 }],
  ['publish-64-log-lines-without-space-for-the-witness', 'kept, 2 lines, unchanged', { call: 'publishCheckpoint', logs: 64 }],
].map(([id, expected, input]) => ({ id: `refusal-parts-${id}`, expected, input }));
for (const { id, expected, input } of cases) assert.equal(await runCase({ ...input, id }), expected, id);
const vector = { schemaVersion: 1, scope: 'Input that only one part of a joined condition refuses', sourceVectors, cases };
writeFileSync(new URL('../vectors/refusal-parts.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
