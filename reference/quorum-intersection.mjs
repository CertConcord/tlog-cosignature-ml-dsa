// How many listed witness keys must sign both of two inconsistent checkpoints before both
// can meet the quorum of one C2SP tlog-policy file. Offline, and without a checkpoint.
import { admittedPolicy } from './tlog-policy.mjs';

const sum = costs => costs.reduce((total, cost) => total + cost, 0);

// The members of a group that two satisfying sets cannot avoid to share. Two choices of
// `threshold` out of n members have at least 2 * threshold - n in common, and every
// member is in one group only, so the members do not affect each other. `members` is in
// file order and the sort is stable, so ties go to the member that is listed first.
function shared(members, threshold, costs) {
  return members.toSorted((a, b) => costs.get(a) - costs.get(b)).slice(0, Math.max(0, 2 * threshold - members.length));
}

export function quorumIntersection(policy) {
  const { witnesses, groups, quorum } = admittedPolicy(policy);
  if (quorum === 'none') return { minKeys: 0, minNames: 0, first: [], second: [], common: [], quorumNone: true };
  const witnessOf = new Map(witnesses.map(item => [item.name, item])), groupOf = new Map(groups.map(item => [item.name, item]));

  // Groups are defined after their members, so file order gives each cost in one pass.
  const keyCost = new Map(witnesses.map(({ name }) => [name, 1])), keysOf = new Map(witnesses.map(item => [item.name, [item]]));
  for (const { name, threshold, members } of groups) {
    keyCost.set(name, sum(shared(members, threshold, keyCost).map(member => keyCost.get(member))));
    keysOf.set(name, members.flatMap(member => keysOf.get(member)));
  }

  // Keys of one key name are one witness if a single member holds all of them that the
  // quorum can reach. If they are spread, the members affect each other: no result.
  const reachable = new Map();
  for (const { key } of keysOf.get(quorum)) reachable.set(key.name, (reachable.get(key.name) ?? 0) + 1);
  const nameCost = new Map();
  for (const { name } of [...witnesses, ...groups]) {
    const held = keysOf.get(name), [{ key }] = held, group = groupOf.get(name);
    if (held.every(item => item.key.name === key.name) && held.length === reachable.get(key.name)) nameCost.set(name, 1);
    else if (!group || group.members.some(member => nameCost.get(member) === null)) nameCost.set(name, null);
    else nameCost.set(name, sum(shared(group.members, group.threshold, nameCost).map(member => nameCost.get(member))));
  }

  // Both sets take the shared members. The first set takes the next members in file order
  // and the second set the ones after them.
  const first = new Set(), second = new Set();
  const take = (name, sets) => {
    if (witnessOf.has(name)) { for (const set of sets) set.add(name); return; }
    const { threshold, members } = groupOf.get(name);
    if (sets.length === 1) { for (const member of members.slice(0, threshold)) take(member, sets); return; }
    const both = shared(members, threshold, keyCost), rest = members.filter(member => !both.includes(member)), own = threshold - both.length;
    for (const member of both) take(member, sets);
    for (const member of rest.slice(0, own)) take(member, [sets[0]]);
    for (const member of rest.slice(own, 2 * own)) take(member, [sets[1]]);
  };
  take(quorum, [first, second]);
  const report = accept => witnesses.filter(({ name }) => accept(name)).map(({ name, key }) =>
    ({ name: Buffer.from(name, 'latin1'), keyName: key.name, keyIDHex: key.keyID.toString('hex'), algorithm: key.algorithm }));
  return { minKeys: keyCost.get(quorum), minNames: nameCost.get(quorum), first: report(name => first.has(name)), second: report(name => second.has(name)),
    common: report(name => first.has(name) && second.has(name)), quorumNone: false };
}
