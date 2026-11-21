// R7, R8: which shipped versions are affected, and the minimal ranges that describe them.
import { parseVersion, lineOf, cmp } from './version.js';

/**
 * R7: v is affected when v >= introducedIn and v's line has no released fix f with v >= f.
 * ctx = { introducedIn, fixes: { line: version }, shipped: { version: date } }.
 */
export function isAffected(v, { introducedIn, fixes, shipped }) {
  if (cmp(v, introducedIn || '0.0.0') < 0) return false;
  const f = fixes?.[lineOf(v)];
  return !(f && f in shipped && cmp(v, f) >= 0);
}

export const affectedVersions = (universe, ctx) => universe.filter((v) => isAffected(v, ctx));

/** R8: each run of affected shipped versions becomes [first affected, first unaffected shipped version). */
export function runs(universe, ctx) {
  const segs = [];
  let cur = null;
  for (const v of universe) {
    if (isAffected(v, ctx)) {
      if (!cur) cur = [v, null];
    } else if (cur) {
      cur[1] = v;
      segs.push(cur);
      cur = null;
    }
  }
  if (cur) segs.push(cur);
  return segs;
}

/** "[9.2.0, 9.7.3) ∪ [10.0.0, ∞)", as on Apache's Log4j page. */
export const notation = (segs) => segs.map(([a, b]) => (b ? `[${a}, ${b})` : `[${a}, ∞)`)).join(' ∪ ');

/** Affected count per line, for every line in lines (0 when none). */
export function countPerLine(affected, lineNames) {
  const out = Object.fromEntries(lineNames.map((l) => [l, 0]));
  for (const v of affected) out[lineOf(v)] = (out[lineOf(v)] ?? 0) + 1;
  return out;
}

export { parseVersion };
