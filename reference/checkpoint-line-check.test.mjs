// The check of the extension lines of a checkpoint: one check for all lines, and the same
// result for each line as a check of the line alone.
import assert from 'node:assert/strict';
import test, { mock } from 'node:test';
import { parseCheckpointEnvelope } from './transport.mjs';

const root = Buffer.alloc(32, 1).toString('base64'), signature = '\u2014 log.example AQIDBAA=\n';
const noteOf = (lines, origin = 'log.example') => `${origin}\n1\n${root}\n${lines.map(line => line + '\n').join('')}\n${signature}`;
const resultOf = note => { try { return parseCheckpointEnvelope(note).body; } catch (error) { return error.code; } };
// The rule for one line.
const good = line => line.length > 0 && !/[\u0000-\u001f]/u.test(line) && Buffer.from(line, 'utf8').toString('utf8') === line;
const units = [0x00, 0x01, 0x09, 0x0b, 0x0c, 0x1f, 0x20, 0x7f, 0x80, 0x85, 0x2028, 0xd7ff, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000, 0xfeff, 0xfffd, 0xffff].map(unit => String.fromCharCode(unit));
const placesOf = text => [text, `${text}ab`, `a${text}b`, `ab${text}`];

function check(lines) {
  const note = noteOf(lines), expected = lines.every(good) ? note.slice(0, note.indexOf('\n\n') + 1) : 'CHECKPOINT_ENCODING';
  // A carriage return is refused before the lines are read.
  assert.equal(resultOf(note), expected, JSON.stringify(lines));
  return expected !== 'CHECKPOINT_ENCODING';
}

test('each code unit at each place of the first, second and last extension line', () => {
  const accepted = new Set();
  for (const unit of units) for (const line of placesOf(unit)) for (const lines of [[line], [line, 'x', 'y'], ['x', line, 'y'], ['x', 'y', line]])
    if (check(lines)) accepted.add(unit);
  assert.deepEqual([...accepted].map(unit => unit.charCodeAt(0).toString(16)), ['20', '7f', '80', '85', '2028', 'd7ff', 'e000', 'feff', 'fffd', 'ffff']);
});

test('halves of a surrogate pair make a pair in one line only', () => {
  const halves = ['\ud800', '\udbff', '\udc00', '\udfff'];
  for (const first of halves) for (const second of halves) {
    const pair = first < '\udc00' && second >= '\udc00';
    for (const line of placesOf(first + second)) for (const lines of [[line, 'x'], ['x', line, 'y'], ['x', line]]) assert.equal(check(lines), pair);
    assert.equal(check([`a${first}`, `${second}b`]), false);
  }
});

test('the first three lines keep their own checks', () => {
  assert.equal(resultOf(noteOf([], 'log\t.example')), 'SUBTREE_NAME');
  assert.equal(resultOf(noteOf(['good'], 'log\u0001.example')), 'SUBTREE_NAME');
  assert.equal(resultOf(noteOf(['bad\t'], 'log\t.example')), 'CHECKPOINT_ENCODING');
  assert.equal(resultOf(`log.example\n1\u0001\n${root}\n\n${signature}`), 'SUBTREE_RANGE');
  const damaged = resultOf(`log.example\n1\n${root}\t\n\n${signature}`);
  assert.deepEqual([damaged, damaged === 'CHECKPOINT_ENCODING'], [resultOf(`log.example\n1\n${root}!\n\n${signature}`), false]);
  assert.equal(resultOf(`log.example\n1\n\n${signature}`), 'CHECKPOINT_ENCODING');
  // An empty line ends the body, so the rest is read as signature lines.
  assert.equal(resultOf(noteOf(['a', '', 'b'])), 'CHECKPOINT_SIGNATURE');
});

test('the number of checks does not grow with the number of extension lines', () => {
  const counts = [];
  for (const count of [1, 2, 1000]) {
    const note = noteOf(Array.from({ length: count }, (_, i) => `line ${i}`));
    const spies = [mock.method(String.prototype, 'isWellFormed'), mock.method(RegExp.prototype, 'test'), mock.method(Buffer, 'from')];
    try { parseCheckpointEnvelope(note); counts.push(spies.map(spy => spy.mock.callCount())); } finally { for (const spy of spies) spy.mock.restore(); }
  }
  assert.deepEqual([counts[1], counts[2]], [counts[0], counts[0]]);
  assert.equal(counts[0][0], 1);
});
