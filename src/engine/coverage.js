// R6, R13: each line's fix status and the overall coverage of a vulnerability.
import { requiredLines, policyDate as policyDateOf, fixPerLine, DEFAULT_PARAMS } from './policy.js';
import { parseVersion } from './version.js';

export const OVERALL = ['gaps', 'scheduled', 'complete'];

/**
 * product: buildProduct() output. vuln: { severity, introducedIn, fixVersions | fixes, exemptions: [{ line, reason }] }.
 * settings: { template, params }. today: 'YYYY-MM-DD' (defaults to product.evalDate).
 */
export function coverage(product, vuln, settings = {}, today = product.evalDate) {
  const { fixes, warnings } = vuln.fixes ? { fixes: vuln.fixes, warnings: [] } : fixPerLine(vuln.fixVersions, vuln.introducedIn);
  const pdate = policyDateOf(fixes, product.shipped, today);
  const { needs, windowStart, latest } = requiredLines({
    lines: product.lines,
    severity: vuln.severity,
    introducedIn: vuln.introducedIn,
    policyDate: pdate,
    template: settings.template ?? 'lts-window',
    params: settings.params ?? DEFAULT_PARAMS,
  });
  const exempt = Object.fromEntries((vuln.exemptions ?? []).map((e) => [String(e.line), e.reason ?? '']));
  const rows = product.lines.map((l) => {
    const { need, why } = needs[l.line];
    const fix = fixes[l.line] ?? null;
    let status;
    if (need === 'not affected' || need === 'not released') status = need;
    else if (l.line in exempt) status = 'exempt';
    else if (fix && fix in product.shipped) status = 'fixed';
    else if (fix) status = 'scheduled';
    else if (need === 'required') status = 'missing';
    else if (need === 'recommended') status = 'recommended';
    else status = 'no fix (not required)';
    return { line: l.line, type: l.type, need, why, fix, status, ...(status === 'exempt' ? { exemptReason: exempt[l.line] } : {}) };
  });
  const gaps = rows.filter((r) => r.status === 'missing').map((r) => r.line);
  const scheduled = rows.filter((r) => r.status === 'scheduled').map((r) => r.line);
  const overall = gaps.length ? 'gaps' : scheduled.length ? 'scheduled' : 'complete';
  const featureOnly = Object.values(fixes).filter((f) => parseVersion(f)[2] === 0);
  const allWarnings = [
    ...warnings,
    ...featureOnly.map((f) => `${f} is a feature release; where technically feasible, ship security updates separately from functionality updates (CRA Annex I Part II(2))`),
  ];
  return { rows, gaps, scheduled, overall, policyDate: pdate, windowStart, latest, fixes, warnings: allWarnings };
}
