// Runs the cases of vectors/evidence-after-fault.json with the trees, keys and lines of three
// earlier vector files. Used by the vector builder and the Node test only.
import { readFileSync } from 'node:fs';
import { sha } from './checkpoint-follow-fixtures.mjs';
import { runCase as runLog } from './tlog-restore-fixtures.mjs';
import { runCase as runWitness } from './witness-restore-fixtures.mjs';
import { runViews } from './witness-views-fixtures.mjs';

const runners = {
  checkWitnessState: ['witness-restore', runWitness],
  checkLogState: ['tlog-restore', runLog],
  compareWitnessViews: ['witness-views', runViews],
};
const loaded = Object.fromEntries(Object.values(runners).map(([name]) => {
  const bytes = readFileSync(new URL(`../vectors/${name}.json`, import.meta.url));
  return [name, { digest: sha(bytes), vector: JSON.parse(bytes) }];
}));
export const sourceVectors = Object.fromEntries(Object.entries(loaded).map(([name, { digest }]) => [`vectors/${name}.json`, digest]));

export async function runCase(item) {
  const [name, run] = runners[item.function];
  const { outcome, clockReads } = await run(loaded[name].vector, item);
  return { ...outcome, ...(clockReads !== undefined && { clockReads }) };
}
export const expectedOf = ({ expected, result, code }) => expected ?? result ?? code;
