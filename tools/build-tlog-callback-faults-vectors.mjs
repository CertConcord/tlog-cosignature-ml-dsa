// Freeze calls of commitAppend and appendEntries whose getters, values or callbacks are at fault.
// No case is signed, so the public key is that of vectors/tlog-commit-publish-cause.json.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { sha } from '../reference/checkpoint-follow-fixtures.mjs';
import { emptyTreeHash } from '../reference/consistency.mjs';
import { runCase } from '../reference/tlog-callback-faults-fixtures.mjs';
import { appendEntries } from '../reference/tlog-tiles.mjs';

const origin = 'log.example/callback-faults', prefix = 'certconcord-';
const { spkiHex } = JSON.parse(readFileSync(new URL('../vectors/tlog-commit-publish-cause.json', import.meta.url))).keys.new;
const vector = {
  schemaVersion: 1,
  scope: 'What the caller of an append gets when a getter, a value or a callback is at fault',
  source: { tiles: 'c2spTiles', checkpoint: 'c2spCheckpoint' },
  at: 1700000300, origin, recordPrefixAscii: prefix, emptyRootHex: emptyTreeHash.toString('hex'),
  keys: { new: { role: 'log', name: origin, algorithm: 'ml-dsa-87', spkiHex } }, cases: [],
};
const rootHex = size => appendEntries({ size: 0n, root: emptyTreeHash }, Array.from({ length: size }, (_, i) => Buffer.from(`${prefix}${i}`)), new Map()).root.toString('hex');

// `repeat` is undefined for none, null for `previous: null`, or the size of an earlier state.
async function add(id, expected, fault, { fn = 'commitAppend', size = 3, count = 2, repeat } = {}) {
  const item = { id: 'tlog-callback-faults-' + id, function: fn, state: { size: String(size), rootHex: rootHex(size) }, count,
    ...(repeat !== undefined && { repeat: { previous: repeat === null ? null : String(repeat) } }), fault };
  const outcome = await runCase(vector, item);
  assert.equal(outcome.expected, expected, `${id} ${JSON.stringify(outcome)}`);
  vector.cases.push({ ...item, ...outcome });
}

const SETTINGS = 'TLOG_COMMIT_SETTINGS', ENTRIES = 'TLOG_TILES_ENTRIES', INPUT = 'TLOG_TILES_INPUT', READ = 'TLOG_COMMIT_READ', CLOCK = 'TLOG_COMMIT_CLOCK';

// A. The settings.
const get = (member, thrown) => ({ at: 'settings', member, thrown }), wrong = (member, value) => ({ at: 'settings', member, value });
await add('getter-of-origin', SETTINGS, get('origin', 'error'));
await add('getter-of-public-key-with-repeat-of-nothing', SETTINGS, get('publicKey', 'frozen-error'), { size: 0, repeat: null });
await add('getter-of-sign-with-repeat', SETTINGS, get('sign', 'error-with-own-members'), { size: 5, count: 1, repeat: 3 });
await add('getter-of-clock', SETTINGS, get('clock', 'text'), { size: 300 });
await add('getter-of-attempts-with-repeat', SETTINGS, get('attempts', 'zero'), { size: 300, count: 1, repeat: 300 });
await add('getter-of-previous-key', SETTINGS, get('previousKey', 'null'), { size: 0, count: 0 });
await add('getter-of-record-with-repeat', SETTINGS, get('record', 'undefined'), { repeat: 3 });
await add('getter-of-origin-with-repeat', SETTINGS, get('origin', 'object-without-prototype'), { size: 5, repeat: 5 });
await add('getter-of-sign-without-entries', SETTINGS, get('sign', 'undefined'), { size: 5, count: 0 });
await add('getter-of-repeat', SETTINGS, get('repeat', 'error'));
await add('getter-of-repeat-without-entries', SETTINGS, get('repeat', 'undefined'), { size: 300, count: 0 });
await add('wrong-origin', SETTINGS, wrong('origin', 'empty-text'));
await add('wrong-public-key-with-repeat', SETTINGS, wrong('publicKey', 'text'), { size: 300, repeat: 5 });
await add('wrong-sign', SETTINGS, wrong('sign', 'text'), { size: 0, count: 1 });
await add('wrong-clock-with-repeat', SETTINGS, wrong('clock', 'number'), { size: 0, count: 1, repeat: null });
await add('wrong-attempts-zero', SETTINGS, wrong('attempts', 'zero'));
await add('wrong-attempts-too-many-with-repeat', SETTINGS, wrong('attempts', 'seventeen'), { size: 5, repeat: 3 });
await add('wrong-attempts-fraction', SETTINGS, wrong('attempts', 'fraction'), { size: 300, count: 0 });
await add('wrong-previous-key-null', SETTINGS, wrong('previousKey', 'null'), { count: 1 });
await add('wrong-previous-key-same-with-repeat', SETTINGS, wrong('previousKey', 'same-key'), { size: 5, count: 1, repeat: 5 });
await add('wrong-record-true', SETTINGS, wrong('record', 'true'), { count: 0 });
await add('wrong-record-null-with-repeat', SETTINGS, wrong('record', 'null'), { size: 300, repeat: 300 });
await add('settings-null', SETTINGS, { at: 'settings-value', value: 'null' });
await add('settings-undefined', SETTINGS, { at: 'settings-value', value: 'undefined' }, { size: 0, count: 0 });

// B. The entries.
const bad = (...list) => ({ at: 'entries', bad: list });
const getter = (index, thrown) => ({ index, how: 'getter', thrown }), type = (index, value) => ({ index, how: 'type', value });
const long = index => ({ index, how: 'long', bytes: 65536 }), hole = index => ({ index, how: 'hole' });
await add('entry-getter-first', ENTRIES, bad(getter(0, 'error')), { count: 3 });
await add('entry-getter-last-with-repeat', ENTRIES, bad(getter(2, 'frozen-error')), { count: 3, repeat: 3 });
await add('entry-getter-only-with-repeat-of-nothing', ENTRIES, bad(getter(0, 'error-with-own-members')), { size: 0, count: 1, repeat: null });
await add('entry-getter-first-of-large-tree', ENTRIES, bad(getter(0, 'text')), { size: 300 });
await add('entry-getter-last-with-earlier-repeat', ENTRIES, bad(getter(1, 'zero')), { size: 300, repeat: 5 });
await add('entry-getter-throws-null', ENTRIES, bad(getter(1, 'null')), { size: 5 });
await add('entry-getter-throws-undefined-with-repeat', ENTRIES, bad(getter(0, 'undefined')), { size: 5, repeat: 5 });
await add('entry-getter-throws-object', ENTRIES, bad(getter(1, 'object-without-prototype')), { size: 0 });
await add('entry-text-first', ENTRIES, bad(type(0, 'text')));
await add('entry-null-last-with-repeat', ENTRIES, bad(type(2, 'null')), { size: 5, count: 3, repeat: 3 });
await add('entry-number', ENTRIES, bad(type(0, 'number')), { size: 0, count: 1 });
await add('entry-proxy', ENTRIES, bad(type(1, 'proxy-of-bytes')));
await add('entry-object-with-repeat', ENTRIES, bad(type(0, 'object')), { size: 300, count: 1, repeat: null });
await add('entry-too-long-first', ENTRIES, bad(long(0)));
await add('entry-too-long-last-with-repeat', ENTRIES, bad(long(1)), { size: 300, repeat: 300 });
await add('entry-hole-first', ENTRIES, bad(hole(0)), { size: 5 });
await add('entry-hole-last-with-repeat', ENTRIES, bad(hole(2)), { size: 0, count: 3, repeat: null });
await add('entry-transferred-with-repeat', ENTRIES, bad({ index: 1, how: 'transferred' }), { size: 5, repeat: 3 });
await add('entries-two-bad', ENTRIES, bad(hole(1), long(2)), { count: 4 });
await add('entries-two-bad-with-repeat', ENTRIES, bad(getter(1, 'error'), type(3, 'text')), { size: 5, count: 4, repeat: 5 });
await add('array-proxy', INPUT, { at: 'array', how: 'proxy' });
await add('array-proxy-with-repeat', INPUT, { at: 'array', how: 'proxy' }, { size: 300, repeat: 3 });
await add('array-is-text', INPUT, { at: 'array', how: 'not-array', value: 'text' }, { size: 0, count: 0 });
await add('array-is-array-like-with-repeat', INPUT, { at: 'array', how: 'not-array', value: 'array-like' }, { size: 5, count: 1, repeat: null });
await add('array-is-undefined', INPUT, { at: 'array', how: 'not-array', value: 'undefined' }, { count: 0 });
const tiles = (size, count = 2) => ({ fn: 'appendEntries', size, count });
await add('tiles-entry-getter-first', ENTRIES, bad(getter(0, 'error')), tiles(0));
await add('tiles-entry-getter-last', ENTRIES, bad(getter(2, 'undefined')), tiles(300, 3));
await add('tiles-entry-getter-last-of-small-tree', ENTRIES, bad(getter(1, 'object-without-prototype')), tiles(5));
await add('tiles-entry-text', ENTRIES, bad(type(0, 'text')), tiles(3));
await add('tiles-entry-too-long-last', ENTRIES, bad(long(1)), tiles(5));
await add('tiles-entry-hole-first', ENTRIES, bad(hole(0)), tiles(300));
await add('tiles-entry-transferred', ENTRIES, bad({ index: 0, how: 'transferred' }), tiles(5));
await add('tiles-entries-two-bad', ENTRIES, bad(type(1, 'proxy-of-bytes'), hole(2)), tiles(3, 3));
await add('tiles-array-proxy', INPUT, { at: 'array', how: 'proxy' }, tiles(300));
await add('tiles-array-is-null', INPUT, { at: 'array', how: 'not-array', value: 'null' }, tiles(0, 0));

// C. The files of the stored state.
await add('files-hole-first', READ, { at: 'files', how: 'hole', index: 0 });
await add('files-hole-last-with-repeat', READ, { at: 'files', how: 'hole', index: 1 }, { size: 300, count: 1, repeat: 300 });
await add('files-hole-in-empty-state-with-repeat', READ, { at: 'files', how: 'hole', index: 0 }, { size: 0, count: 1, repeat: null });
await add('files-proxy', READ, { at: 'files', how: 'proxy' }, { size: 5 });
await add('files-proxy-with-repeat', READ, { at: 'files', how: 'proxy' }, { size: 5, repeat: 3 });
const path = (index, value) => ({ at: 'files', how: 'path', index, value });
await add('files-path-number-without-entries', READ, path(0, 'number'), { count: 0 });
await add('files-path-undefined-with-repeat', READ, path(1, 'undefined'), { count: 1, repeat: 3 });
await add('files-path-null', READ, path(0, 'null'), { size: 300 });
await add('files-path-string-object-with-repeat', READ, path(1, 'string-object'), { size: 300, repeat: null });
await add('files-path-bytes', READ, path(1, 'bytes'), { size: 0 });

// D. The clock.
const throws = thrown => ({ at: 'clock', how: 'throws', thrown }), returns = value => ({ at: 'clock', how: 'returns', value });
const rejects = thrown => ({ at: 'clock', how: 'rejects', thrown });
await add('clock-throws-error', CLOCK, throws('error'));
await add('clock-throws-frozen-error-with-repeat', CLOCK, throws('frozen-error'), { size: 300, count: 1, repeat: 300 });
await add('clock-throws-error-with-own-members-with-repeat', CLOCK, throws('error-with-own-members'), { size: 0, repeat: null });
await add('clock-throws-text-without-entries', CLOCK, throws('text'), { size: 5, count: 0 });
await add('clock-throws-zero-without-entries', CLOCK, throws('zero'), { size: 0, count: 0 });
await add('clock-throws-null-with-repeat', CLOCK, throws('null'), { size: 5, repeat: 5 });
await add('clock-throws-undefined-after-many-entries', CLOCK, throws('undefined'), { count: 300 });
await add('clock-throws-object', CLOCK, throws('object-without-prototype'), { size: 0, count: 1 });
await add('clock-rejects', CLOCK, rejects('error'));
await add('clock-rejects-without-entries', CLOCK, rejects('undefined'), { size: 300, count: 0 });
await add('clock-resolves-with-repeat', CLOCK, { at: 'clock', how: 'resolves' }, { size: 5, count: 1, repeat: 5 });
await add('clock-resolves-without-entries', CLOCK, { at: 'clock', how: 'resolves' }, { count: 0 });
await add('clock-gives-thenable-with-repeat', CLOCK, { at: 'clock', how: 'thenable' }, { repeat: 3 });
await add('clock-gives-zero', CLOCK, returns('zero'), { size: 0, count: 1 });
await add('clock-gives-negative', CLOCK, returns('negative'));
await add('clock-gives-fraction-without-entries', CLOCK, returns('fraction'), { size: 5, count: 0 });
await add('clock-gives-text', CLOCK, returns('time-as-text'), { size: 300 });
await add('clock-gives-undefined', CLOCK, returns('undefined'), { count: 1 });

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-callback-faults.json', import.meta.url), text);
console.log('tlog-callback-faults vectors', vector.cases.length, sha(text), text.length);
