// R8-R10: the CVE JSON 5 "versions" block, and the evaluator from the CVE schema docs
// (CVEProject/cve-schema, schema/docs/versions.md), used for the self-check and for stale records.
import { cmp } from './version.js';

export function cveBlock(segs) {
  return {
    versions: segs.map(([a, b]) => ({ version: a, versionType: 'semver', lessThan: b ?? '*', status: 'affected' })),
    defaultStatus: 'unaffected',
  };
}

/** The status the record gives to version v. */
export function cveStatus(v, block) {
  for (const o of block?.versions ?? []) {
    if ('lessThan' in o || 'lessThanOrEqual' in o) {
      const lo = cmp(v, o.version) >= 0;
      const hi = 'lessThan' in o
        ? o.lessThan === '*' || cmp(v, o.lessThan) < 0
        : o.lessThanOrEqual === '*' || cmp(v, o.lessThanOrEqual) <= 0;
      if (lo && hi) {
        let st = o.status;
        for (const c of [...(o.changes ?? [])].sort((a, b) => cmp(a.at, b.at))) if (cmp(c.at, v) <= 0) st = c.status;
        return st;
      }
    } else if (o.version === v) {
      return o.status;
    }
  }
  return block?.defaultStatus ?? 'unknown';
}

/** R9 and R10: shipped versions the block classifies differently from the truth. Empty means consistent. */
export function misclassified(block, universe, isAffectedFn) {
  return universe.filter((v) => (cveStatus(v, block) === 'affected') !== isAffectedFn(v));
}
