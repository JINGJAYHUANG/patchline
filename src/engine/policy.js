// R4, R5: the policy date and which release lines a vulnerability's fix must reach.
import { cmp, cmpLine, lineOf } from './version.js';
import { minusMonths } from './dates.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const TEMPLATES = ['lts-window', 'latest-only', 'last-n-minors'];

/** Defaults from Atlassian's published Security Bug Fix Policy, as parameters (DESIGN.md E1). */
export const DEFAULT_PARAMS = {
  featureWindowMonths: 6,
  ltsRequired: { critical: true, high: false, medium: false, low: false },
  featureWindowFor: { critical: true, high: false, medium: false, low: false },
  n: 3,
};

/** R4: release date of the earliest released fix version; today if none is released. */
export function policyDate(fixes, shipped, today) {
  const dates = Object.values(fixes ?? {}).filter((f) => f in shipped && shipped[f]).map((f) => shipped[f]).sort();
  return dates[0] ?? today;
}

/**
 * R5: for each line, { need, why }. need is one of: not affected, not released, required, recommended,
 * not required. lines come from buildProduct(); introducedIn is the version where the vulnerable code first shipped.
 */
export function requiredLines({ lines, severity, introducedIn, policyDate: pdate, template = 'lts-window', params = DEFAULT_PARAMS }) {
  const p = { ...DEFAULT_PARAMS, ...params };
  const introLine = lineOf(introducedIn);
  const windowStart = minusMonths(pdate, p.featureWindowMonths);
  const releasedByPolicy = lines.filter((l) => l.released && l.firstRelease && l.firstRelease <= pdate).map((l) => l.line).sort(cmpLine);
  const features = lines.filter((l) => l.type === 'feature' && l.released && l.firstRelease && l.firstRelease <= pdate).map((l) => l.line);
  const latest = features.sort(cmpLine).at(-1) ?? null;
  const needs = {};
  for (const l of [...lines].sort((a, b) => cmpLine(a.line, b.line))) {
    let r;
    if (cmpLine(l.line, introLine) < 0) r = ['not affected', `the vulnerable code first shipped in ${introducedIn}`];
    else if (!l.released) r = ['not released', 'no version of this line has shipped yet'];
    else if (!l.firstRelease || l.firstRelease > pdate) r = ['required', 'line first shipped after the fix was released, so it must contain the fix'];
    else if (template === 'latest-only') {
      r = l.line === releasedByPolicy.at(-1)
        ? ['required', 'latest line (latest-only policy)']
        : ['not required', 'earlier line: customers upgrade to the latest line free of charge (latest-only policy, CRA Art. 13(10))'];
    } else if (template === 'last-n-minors') {
      r = releasedByPolicy.slice(-p.n).includes(l.line)
        ? ['required', `one of the ${p.n} most recent lines`]
        : ['not required', `older than the ${p.n} most recent lines`];
    } else if (l.type === 'lts') {
      if (l.endOfSupport && l.endOfSupport < pdate) r = ['not required', `LTS support ended ${l.endOfSupport}`];
      else if (p.ltsRequired[severity]) r = ['required', `supported LTS (until ${l.endOfSupport ?? 'no end date set'})`];
      else r = ['recommended', 'supported LTS: backport if feasible'];
    } else if (l.line === latest) r = ['required', 'latest feature release'];
    else if (p.featureWindowFor[severity] && l.firstRelease >= windowStart) {
      r = ['required', `feature line first released ${l.firstRelease}, within ${p.featureWindowMonths} months before ${pdate}`];
    } else {
      r = ['not required', `feature line first released ${l.firstRelease}` + (p.featureWindowFor[severity] ? `, before ${windowStart}` : ', not the latest feature release')];
    }
    needs[l.line] = { need: r[0], why: r[1] };
  }
  return { needs, windowStart, latest };
}

/** The fix version per line: the earliest valid fix version on each line at or above the introducing line. */
export function fixPerLine(fixVersions, introducedIn) {
  const fixes = {};
  const warnings = [];
  const introLine = introducedIn ? lineOf(introducedIn) : null;
  for (const raw of fixVersions ?? []) {
    const v = String(raw ?? '').trim();
    let line;
    try {
      line = lineOf(v);
    } catch {
      warnings.push(`fix version '${v}' is not MAJOR.MINOR.PATCH; ignored`);
      continue;
    }
    if (introLine && cmpLine(line, introLine) < 0) {
      warnings.push(`fix version ${v} is on line ${line}, older than the introducing version ${introducedIn}; ignored`);
      continue;
    }
    if (!fixes[line] || cmp(v, fixes[line]) < 0) fixes[line] = v;
  }
  return { fixes, warnings };
}
