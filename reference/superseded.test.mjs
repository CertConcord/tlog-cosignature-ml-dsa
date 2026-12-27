// superseded.json lists the cases of earlier vectors whose expectation a later change replaced.
// The vector files keep their bytes. The test of a corpus reads `now` for a listed case. A member
// that `now` leaves out has no expectation any more, and that test checks that it has no value.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const order = (a, b) => compare(a.file, b.file) || compare(a.array, b.array) || compare(a.id, b.id);
// The value at a JSON Pointer (RFC 6901).
const at = (value, pointer) => pointer.split('/').slice(1).reduce((found, part) => {
  const name = part.replaceAll('~1', '/').replaceAll('~0', '~');
  assert(found !== null && typeof found === 'object' && Object.hasOwn(found, name), 'the pointer names a value');
  return found[name];
}, value);

function checkIndex({ format, entries, ...rest }, vectorOf, changes, exists) {
  assert.equal(format, 'superseded-index-1');
  assert.deepEqual(rest, {});
  for (const [index, entry] of entries.entries()) {
    assert.deepEqual(Object.keys(entry), ['file', 'array', 'id', 'earlier', 'now', 'since', 'heldBy']);
    const { file, array, id, earlier, now, since, heldBy } = entry;
    assert(index === 0 || order(entries[index - 1], entry) < 0, 'in order, and none twice');
    assert.match(array, /^\//);
    const cases = at(vectorOf(file), array);
    assert(Array.isArray(cases), 'the pointer names an array');
    const found = cases.filter(item => item.id === id);
    assert.equal(found.length, 1, 'the case occurs once in this array');
    assert(Object.keys(earlier).length > 0 && Object.keys(now).length > 0);
    for (const [member, value] of Object.entries(earlier)) {
      assert.deepEqual(found[0][member], value);
      if (Object.hasOwn(now, member)) assert.notDeepEqual(now[member], value);
    }
    for (const member of Object.keys(now)) assert(Object.hasOwn(earlier, member) || !Object.hasOwn(found[0], member), 'the case has no such member');
    assert.equal(changes.split('\n').filter(line => line === `## ${since}`).length, 1, 'the heading occurs once');
    assert(heldBy === null || exists(heldBy));
  }
}

test('the index of superseded expectations is correct', () => {
  const text = read('superseded.json'), index = JSON.parse(text);
  assert.equal(text, JSON.stringify(index, null, 2) + '\n');
  checkIndex(index, file => JSON.parse(read(file)), read('CHANGES.md'), path => existsSync(new URL(`../${path}`, import.meta.url)));
});

test('each fault of an entry is found', () => {
  const entry = { file: 'a', array: '/cases', id: 'one', earlier: { expected: 'X', size: 1 }, now: { expected: 'Y', size: 2 }, since: 'New', heldBy: null };
  const vector = { cases: [{ id: 'one', expected: 'X', size: 1, other: 1 }, { id: 'two', expected: 'X' }, { id: 'two', expected: 'X' }],
    'part/~': { cases: [{ id: 'one', expected: 'X', size: 1 }] }, more: [{ id: 'three', expected: 'X' }, { id: 'zero', expected: 'X' }], object: { length: 1 } };
  const check = (entries, changes = '# Changes\n\n## New\n') => checkIndex({ format: 'superseded-index-1', entries }, () => vector, changes, () => false);
  const nested = { ...entry, array: '/part~1~0/cases' }, third = { ...entry, array: '/more', id: 'three', earlier: { expected: 'X' }, now: { expected: 'Y' } };
  check([]);
  check([entry, third, { ...third, id: 'zero' }, nested, { ...entry, file: 'b' }]);
  // A member without an expectation now, a new member, and null as a value.
  for (const now of [{ expected: 'Y' }, { size: 2 }, { fault: 'Z' }, { expected: 'Y', size: 2, fault: 'Z' }, { expected: null }]) check([{ ...entry, now }]);
  for (const change of [{ id: 'none' }, { id: 'two', earlier: { expected: 'X' }, now: { expected: 'Y' } }, { array: '/more' }, { array: '/none' }, { array: '' }, { array: 'x/cases' },
    { array: '/object' }, { earlier: { expected: 'Z', size: 1 } }, { now: { expected: 'X' } }, { now: { expected: 'Y', size: 1 } }, { now: { expected: 'Y', other: 2 } }, { now: { expected: 'Y', other: 1 } },
    { earlier: {} }, { earlier: {}, now: { fault: 'Z' } }, { now: {} }, { earlier: { missing: 1 }, now: { missing: 2 } }, { since: 'Old' }, { heldBy: 'nowhere' }, { extra: 1 }]) {
    assert.throws(() => check([{ ...entry, ...change }]), assert.AssertionError, JSON.stringify(change));
  }
  const { array, ...without } = entry;
  assert.throws(() => check([without]), assert.AssertionError);
  for (const entries of [[entry, entry], [nested, entry], [{ ...third, id: 'zero' }, third], [{ ...entry, file: 'b' }, entry]]) assert.throws(() => check(entries), assert.AssertionError);
  assert.throws(() => check([entry], '## New\n## New\n'), assert.AssertionError);
});
