// Reads the clock of a caller. Not a public entry point.
import { syncValue } from './sync-value.mjs';

// Gives what the clock gives. What the clock throws goes on to the caller. Only
// collectWitnessLines, which states this, uses this function directly.
export const readThrowingClock = clock => syncValue(clock());

// Gives undefined, which is a wrong value, if the clock throws.
export function readClock(clock) {
  try { return readThrowingClock(clock); } catch { return undefined; }
}
