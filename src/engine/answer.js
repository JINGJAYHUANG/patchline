// R12: the answer for one version, the same for a person, Patchline's agent, a Studio agent or an MCP client.
import { cmp, cmpLine, lineOf, sortVersions } from './version.js';
import { isAffected } from './ranges.js';

/**
 * ctx = { introducedIn, fixes: { line: version }, shipped: { version: date } };
 * rowStatus = { line: status } from coverage(). Returns { status, reason }.
 */
export function answer(version, ctx, rowStatus = {}) {
  const v = String(version ?? '').trim();
  if (!(v in ctx.shipped)) return { status: 'unknown version', reason: `${v} is not a shipped version of this product` };
  if (!isAffected(v, ctx)) {
    return cmp(v, ctx.introducedIn || '0.0.0') < 0
      ? { status: 'not affected', reason: `the vulnerable code first shipped in ${ctx.introducedIn}` }
      : { status: 'not affected', reason: `fixed in ${ctx.fixes[lineOf(v)]}` };
  }
  const l = lineOf(v);
  const f = ctx.fixes?.[l];
  if (f && f in ctx.shipped) return { status: 'affected', reason: `upgrade to ${f}` };
  if (f) return { status: 'affected', reason: `no fixed version on ${l} yet; fix planned in ${f}` };
  const higher = sortVersions(Object.values(ctx.fixes ?? {}).filter((x) => x in ctx.shipped && cmpLine(lineOf(x), l) > 0));
  const gap = rowStatus[l] === 'missing' ? ' (policy gap: this line needs a fix)' : '';
  return {
    status: 'affected',
    reason: higher.length
      ? `no fix on ${l}${gap}; nearest fixed version on a newer line: ${higher[0]}`
      : `no fix on ${l}${gap}; no newer line has a fixed version yet`,
  };
}
