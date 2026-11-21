// R1: version grammar and order. A version is MAJOR.MINOR.PATCH with non-negative integers and no
// leading zeros; anything else is rejected, never guessed. Mirrors research/golden_check.py parse().

const PART = /^(0|[1-9][0-9]*)$/;

/** Parses "9.10.2" into [9, 10, 2]. Throws with the oracle's message for anything else. */
export function parseVersion(v) {
  const s = String(v ?? '').trim();
  const p = s.split('.');
  if (p.length !== 3 || !p.every((x) => PART.test(x))) throw new Error(`'${s}' is not MAJOR.MINOR.PATCH`);
  return p.map(Number);
}

/** The parsed parts, or null for a string that is not MAJOR.MINOR.PATCH. */
export function tryParse(v) {
  try {
    return parseVersion(v);
  } catch {
    return null;
  }
}

export const isVersion = (v) => tryParse(v) !== null;

function cmpParts(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** Numeric comparison per component, so 9.10.0 > 9.9.0. */
export const cmp = (a, b) => cmpParts(parseVersion(a), parseVersion(b));

/** "9.2.14" -> "9.2". */
export function lineOf(v) {
  const [a, b] = parseVersion(v);
  return `${a}.${b}`;
}

/** Comparison of release lines ("9.10" > "9.9"). */
export const cmpLine = (a, b) => cmpParts(String(a).split('.').map(Number), String(b).split('.').map(Number));

export const sortVersions = (vs) => [...vs].sort(cmp);
export const sortLines = (ls) => [...ls].sort(cmpLine);
