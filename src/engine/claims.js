// R11: a draft advisory's claims, parsed strictly and compared with the computed truth.
import { parseVersion, cmp, lineOf, sortVersions } from './version.js';

const V = '([0-9]+\\.[0-9]+\\.[0-9]+)';
const FORMS = [
  [new RegExp(`^\\[\\s*${V}\\s*,\\s*${V}\\s*([)\\]])$`), (m) => ({ lo: m[1], hi: m[2], hiIncl: m[3] === ']' })],
  [new RegExp(`^>=\\s*${V}\\s*<(=?)\\s*${V}$`), (m) => ({ lo: m[1], hi: m[3], hiIncl: m[2] === '=' })],
  [new RegExp(`^<(=?)\\s*${V}$`), (m) => ({ lo: null, hi: m[2], hiIncl: m[1] === '=' })],
  [new RegExp(`^${V}\\s*-\\s*${V}$`), (m) => ({ lo: m[1], hi: m[2], hiIncl: true })],
  [new RegExp(`^${V}$`), (m) => ({ lo: m[1], hi: m[1], hiIncl: true })],
  [/^all$/i, () => ({ lo: null, hi: null, hiIncl: true })],
];
const HELP = 'Use [a, b), [a, b], a - b, < b, <= b, >= a < b, a single version, or all; separate terms with ; or ∪';

function termText(t) {
  if (t.lo === null && t.hi === null) return 'all';
  if (t.lo === null) return `${t.hiIncl ? '<=' : '<'} ${t.hi}`;
  if (t.lo === t.hi && t.hiIncl) return t.lo;
  return `[${t.lo}, ${t.hi}${t.hiIncl ? ']' : ')'}`;
}

/** Parses an affected-versions claim. Returns { ok, terms, echo } or { ok: false, error }. */
export function parseAffectedClaim(text) {
  const s = String(text ?? '').trim();
  if (!s) return { ok: false, error: `The affected claim is empty. ${HELP}.` };
  const terms = [];
  for (const raw of s.split(/;|∪/)) {
    const t = raw.trim();
    if (!t) return { ok: false, error: `Empty term in '${s}'. ${HELP}.` };
    if (/^>=\s*\S+$/.test(t)) return { ok: false, error: `'${t}' has no upper bound: add '< b' (for example '${t} < 10.0.2') or use 'all'.` };
    const form = FORMS.find(([re]) => re.test(t));
    if (!form) return { ok: false, error: `'${t}' is not a range. ${HELP}. Versions must be MAJOR.MINOR.PATCH (no x or *).` };
    const term = form[1](t.match(form[0]));
    for (const v of [term.lo, term.hi]) {
      if (v !== null) {
        try {
          parseVersion(v);
        } catch (e) {
          return { ok: false, error: `${e.message} (in '${t}')` };
        }
      }
    }
    if (term.lo !== null && term.hi !== null && cmp(term.lo, term.hi) > 0) return { ok: false, error: `'${t}' runs backwards: ${term.lo} is above ${term.hi}.` };
    terms.push(term);
  }
  return { ok: true, terms, echo: terms.map(termText).join(' ∪ ') };
}

/** Parses "10.0.2, 9.7.3". An empty string means no fixed versions are claimed. */
export function parseFixedClaim(text) {
  const parts = String(text ?? '').split(/[,;]/).map((p) => p.trim()).filter(Boolean);
  for (const p of parts) {
    try {
      parseVersion(p);
    } catch (e) {
      return { ok: false, error: `${e.message} (in the fixed versions)` };
    }
  }
  return { ok: true, versions: sortVersions([...new Set(parts)]) };
}

export const inClaim = (v, terms) =>
  terms.some((t) => (t.lo === null || cmp(v, t.lo) >= 0) && (t.hi === null || (t.hiIncl ? cmp(v, t.hi) <= 0 : cmp(v, t.hi) < 0)));

/**
 * Misses (affected but not claimed, the dangerous direction) come first, then false alarms, then fixed
 * versions not listed, then listed versions that are not a released fix version. Never edits the draft.
 */
export function checkClaims({ universe, affected, terms, claimedFixed, fixes, shipped }) {
  const truth = new Set(affected);
  const misses = universe.filter((v) => truth.has(v) && !inClaim(v, terms));
  const falseAlarms = universe.filter((v) => !truth.has(v) && inClaim(v, terms));
  const trueFixed = sortVersions([...new Set(Object.values(fixes ?? {}).filter((f) => f in shipped))]);
  const missesPerLine = {};
  for (const v of misses) missesPerLine[lineOf(v)] = (missesPerLine[lineOf(v)] ?? 0) + 1;
  return {
    misses,
    missesPerLine,
    falseAlarms,
    fixedNotListed: trueFixed.filter((f) => !claimedFixed.includes(f)),
    listedNotFixed: claimedFixed.filter((f) => !trueFixed.includes(f)),
  };
}
