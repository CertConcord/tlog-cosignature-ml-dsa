// Freeze calls in which a file, a tile or the clock fails while other data shows a conflict.
// All trees, keys and lines are stored in earlier vector files, so nothing is signed here.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { expectedOf, runCase, sourceVectors } from '../reference/evidence-after-fault-fixtures.mjs';

const vector = {
  schemaVersion: 1,
  scope: 'A fault of a file, a tile or the clock does not hide a conflict that the other data shows',
  source: { witness: 'c2spWitness', cosignature: 'c2spCosignature', tiles: 'c2spTiles', signedNote: 'c2spNote', policy: 'c2spPolicy' },
  sourceVectors, cases: [],
};
async function add(id, item, expected) {
  item = { id: 'evidence-after-fault-' + id, ...item };
  const outcome = await runCase(item);
  assert.equal(expectedOf(outcome), expected, id);
  vector.cases.push({ ...item, expected, outcome });
}
const FORK = 'INCONSISTENT', kinds = ['throw', 'missing', 'flip', 'cut'];
// The comparison with the tree a600 needs the tiles `high` and `top` for every smaller size
// here, and `low` only for the sizes between 256 and 512.
const low = 'tile/0/001', high = 'tile/0/002.p/88', top = 'tile/1/000.p/2';

// The restored record of a witness.
const times = { a300: 0, a303: 10, a305: 20, a600: 30, x303: 10, e256: 0, e512: 10 }, at = 1700000100;
const cosigned = id => ({ checkpoint: id, lines: [`log-${id}`, `w-${id}-${times[id]}`] });
const witness = (id, record, notes, changes, expected, { logs = ['log'], written = ['a600'] } = {}) => add('witness-' + id, { function: 'checkWitnessState', witness: ['w'], logs,
  record: record && { checkpoint: record, timestamp: at + times[record] }, notes: notes.map(note => typeof note === 'string' ? cosigned(note) : note), written, ...(changes && { changes }) }, expected);
const errors = { throw: 'READ', missing: 'TLOG_TILES_MISSING', flip: 'TLOG_TILES_ROOT', cut: 'TLOG_TILES_LENGTH' };
const errorOf = (kind, prefix) => kind === 'throw' ? `${prefix}_READ` : errors[kind];
for (const kind of kinds) {
  await witness(`${kind}-before-the-fork`, null, ['a303', 'e512', 'a600'], { [low]: kind }, FORK);
  await witness(`${kind}-without-a-fork`, null, ['a303', 'a600'], { [low]: kind }, errorOf(kind, 'WITNESS_RESTORE'));
}
await witness('fault-after-the-fork', null, ['e512', 'a303', 'a600'], { [low]: 'throw' }, FORK);
await witness('fault-between-two-forks', null, ['e256', 'a303', 'e512', 'a600'], { [low]: 'throw' }, FORK);
await witness('fault-of-the-tree-of-the-record', 'a303', ['e512', 'a600'], { [low]: 'throw' }, FORK);
await witness('fork-of-the-record', 'e512', ['a303', 'a600'], { [low]: 'throw' }, FORK);
await witness('failed-read-is-not-repeated', null, ['a300', 'a303', 'e512', 'a600'], { [low]: 'throw' }, FORK);
await witness('failed-read-of-all-trees', null, ['a303', 'e512', 'a600'], { [top]: 'throw' }, 'WITNESS_RESTORE_READ');
await witness('the-first-of-two-faults', null, ['a303', 'e512', 'a600'], { [low]: 'cut', [top]: 'flip' }, 'TLOG_TILES_LENGTH');
await witness('the-first-of-two-other-faults', null, ['e512', 'a303', 'a600'], { [low]: 'cut', [top]: 'flip' }, 'TLOG_TILES_ROOT');
await witness('the-fault-of-the-record-is-last', 'e512', ['a303', 'a600'], { [low]: 'cut', [top]: 'flip' }, 'TLOG_TILES_LENGTH');
await witness('two-forks-and-one-has-a-fault', null, ['x303', 'e512', 'a600'], { [low]: 'throw' }, FORK);
await witness('fault-and-the-record-is-current', 'a600', ['a303'], { [low]: 'throw' }, 'WITNESS_RESTORE_READ');
// A log key that is listed twice gives one line.
await witness('log-key-is-listed-twice', null, ['a600'], null, 'BEHIND', { logs: ['log', 'log'] });
await witness('log-keys-are-listed-twice', null, [{ checkpoint: 'a303', lines: ['log-new-a303', 'log-a303', 'w-a303-10'] }], null, 'BEHIND', { logs: ['log-new', 'log', 'log-new', 'log'], written: ['a303'] });
await witness('ed25519-log-key-is-listed-twice', null, [{ checkpoint: 'none', lines: ['ed25519-none', 'w-none-10'] }], null, 'BEHIND', { logs: ['log-ed', 'log-ed'], written: [] });

// The restored state of a log.
const log = (id, state, notes, changes, expected, written = ['a600']) => add('log-' + id, { function: 'checkLogState', policy: ['log <log>', 'quorum none'], state,
  notes: notes.map(id => ({ checkpoint: id, lines: [`log-${id}`] })), written, changes }, expected);
for (const kind of kinds) {
  await log(`${kind}-before-the-fork`, null, ['a303', 'x550', 'a600'], { [low]: kind }, FORK);
  await log(`${kind}-without-a-fork`, null, ['a303', 'a600'], { [low]: kind }, errorOf(kind, 'TLOG_RESTORE'));
}
await log('fault-after-the-fork', null, ['x550', 'a303', 'a600'], { [low]: 'throw' }, FORK);
await log('fault-of-the-tree-of-the-state', { tree: 'a303' }, ['x550', 'a600'], { [low]: 'throw' }, FORK);
await log('fork-of-the-state', { tree: 'x550' }, ['a303', 'a600'], { [low]: 'throw' }, FORK);
await log('the-state-is-the-largest-tree', { tree: 'a600' }, ['a303', 'x550'], { [low]: 'throw' }, FORK);
await log('fault-and-the-state-is-current', { tree: 'a600' }, ['a303'], { [low]: 'throw' }, 'TLOG_RESTORE_READ');
await log('failed-read-is-not-repeated', null, ['a300', 'a303', 'x550', 'a600'], { [low]: 'throw' }, FORK);
await log('failed-read-of-all-trees', null, ['a303', 'x550', 'a600'], { [top]: 'throw' }, 'TLOG_RESTORE_READ');
await log('the-first-of-two-faults', null, ['x303', 'x550', 'a600'], { [low]: 'cut', [high]: 'missing' }, 'TLOG_TILES_LENGTH');
await log('the-first-of-two-other-faults', null, ['x550', 'x303', 'a600'], { [low]: 'cut', [high]: 'missing' }, 'TLOG_TILES_MISSING');
await log('the-fault-of-the-state-is-last', { tree: 'x550' }, ['x303', 'a600'], { [low]: 'cut', [high]: 'missing' }, 'TLOG_TILES_LENGTH');

// The views of the witnesses. A reply waits until the clock was read `afterReads` times.
const reply = (checkpoint, witness, afterReads = 0) => ({ checkpoint, lines: [checkpoint, `${checkpoint}-${witness}`], ...(afterReads && { afterReads }) });
const views = (id, stored, servers, clock, expected, extra = {}) => add('views-' + id, { function: 'compareWitnessViews',
  policy: ['log <log>', 'witness w1 <w1>', 'witness w2 <w2>', 'witness w3 <w3>', 'quorum none'], stored: { checkpoint: stored, lines: [stored] }, servers,
  prefixes: Object.fromEntries(Object.keys(servers).map((id, i) => [`w${i + 1}`, id])), maxAge: 3600, clock, ...extra }, expected);
const CLOCK = 'WITNESS_VIEWS_CLOCK', second = ['at', 'throws'], absent = { status: 404, afterReads: 1 };
await views('fork-and-the-clock-fails-at-a-404', 'n5', { a: reply('b5', 'w1'), b: absent }, second, FORK);
await views('no-fork-and-the-clock-fails-at-a-404', 'n5', { a: reply('n5', 'w1'), b: absent }, second, CLOCK);
for (const fault of ['throws', 'promise', 'negative']) await views(`fork-and-the-clock-${fault}`, 'n5', { a: reply('b5', 'w1') }, [fault], FORK);
await views('fork-of-another-size', 'n3', { a: reply('a5', 'w1') }, ['throws'], FORK);
await views('fork-of-another-size-and-a-tile-fails', 'n3', { a: reply('b5', 'w1'), b: reply('a6', 'w2') }, ['throws'], FORK, { tiles: { w1: 'fails' } });
await views('fork-between-two-views', 'n3', { a: reply('n5', 'w1'), b: reply('b6', 'w2') }, ['throws'], FORK);
await views('fork-with-the-view-before-the-fault', 'n5', { a: reply('b5', 'w1'), b: reply('n5', 'w2', 1) }, second, FORK);
await views('fork-with-the-view-after-the-fault', 'n5', { a: reply('n5', 'w1'), b: reply('b5', 'w2', 1) }, ['throws', 'at'], FORK);
await views('no-fork-and-the-clock-fails-once', 'n3', { a: reply('n5', 'w1'), b: reply('n6', 'w2', 1) }, ['throws', 'at'], CLOCK);
await views('no-fork-of-another-size', 'n3', { a: reply('n5', 'w1') }, ['throws'], CLOCK);
await views('no-fork-and-a-tile-fails', 'n3', { a: reply('n5', 'w1') }, ['throws'], CLOCK, { tiles: { w1: 'fails' } });
const others = { 'an-answer-that-is-no-checkpoint': { length: 0 }, 'a-checkpoint-of-another-log': { checkpoint: 'other5', lines: ['other5'] },
  'a-view-that-the-log-did-not-sign': { checkpoint: 'n5', lines: ['n5-w2'] } };
for (const [id, answer] of Object.entries(others)) {
  await views(`fork-and-${id}`, 'n5', { a: reply('b5', 'w1'), b: { ...answer, afterReads: 1 } }, second, FORK);
  await views(`no-fork-and-${id}`, 'n5', { a: reply('n5', 'w1'), b: { ...answer, afterReads: 1 } }, second, CLOCK);
}
await views('a-view-that-the-log-did-not-sign-is-no-fork', 'n5', { a: { checkpoint: 'b5', lines: ['b5-w1'] } }, ['throws'], CLOCK);
await views('fork-and-a-witness-line-that-is-damaged', 'n5', { a: { checkpoint: 'a5', lines: ['a5', 'a5-w1-damaged'] } }, ['throws'], FORK);
await views('fork-and-another-status', 'n5', { a: reply('b5', 'w1'), b: { status: 500 } }, ['throws'], FORK);
await views('fork-and-a-lost-connection', 'n5', { a: reply('b5', 'w1'), b: { close: true } }, ['throws'], FORK);
await views('fork-at-one-address-of-two-witnesses', 'n5', { a: { checkpoint: 'b5', lines: ['b5', 'b5-w1', 'b5-w2'] } }, ['throws'], FORK, { prefixes: { w1: 'a', w2: 'a' } });
await views('the-clock-fails-at-the-last-reading', 'n3', { a: reply('n5', 'w1') }, second, CLOCK);
await views('fork-and-a-body-that-is-not-utf-8', 'n5', { a: reply('b5', 'w1'), b: { bodyHex: 'ff', afterReads: 1 } }, second, FORK);
await views('the-last-reading-is-not-needed-for-a-fork', 'n5', { a: reply('b5', 'w1') }, second, FORK);

const output = new URL('../vectors/evidence-after-fault.json', import.meta.url);
writeFileSync(output, JSON.stringify(vector, null, 1) + '\n', { flag: 'wx' });
console.log(vector.cases.length, 'cases');
