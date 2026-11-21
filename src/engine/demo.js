// Sample data "Larkspur Server" (all fictional). Dates are offsets from the load day D, so the golden
// numbers (oracle reference day 2026-12-01) are the same on any day. Generator mirrors golden_check.py.
import { addDays, daysBetween, roundHalfEven } from './dates.js';

export const DEMO_D0 = '2026-12-01';
export const PROJECT_KEY = 'LRK';
export const PRODUCT_NAME = 'Larkspur Server';

// line: [type, first release offset, last patch, last release offset, end-of-support offset or null]
const LINES = [
  ['8.19', 'lts', -1001, 12, -77, -62],
  ['9.2', 'lts', -658, 14, -21, 273],
  ['9.5', 'feature', -357, 6, -119, null],
  ['9.6', 'feature', -133, 3, -28, null],
  ['9.7', 'feature', -56, 3, -6, null],
  ['10.0', 'feature', -14, 2, -3, null],
];
const PLANNED = [['9.2.15', 9], ['9.6.4', 9], ['10.1.0', 49]];

/** 49 versions: 46 released (release dates evenly spaced per line, as in the oracle) and 3 planned. */
export function sampleVersions(day = DEMO_D0) {
  const out = [];
  for (const [line, , first, n, last] of LINES) {
    const span = last - first;
    for (let p = 0; p <= n; p++) {
      out.push({ name: `${line}.${p}`, released: true, releaseDate: addDays(day, first + (n ? roundHalfEven((span * p) / n) : 0)) });
    }
  }
  for (const [name, off] of PLANNED) out.push({ name, released: false, releaseDate: addDays(day, off) });
  return out;
}

export function sampleLines(day = DEMO_D0) {
  return LINES.map(([line, type, , , , eos]) => ({ line, type, endOfSupport: eos === null ? null : addDays(day, eos) }));
}

/** The five sample work items (type Bug, label security). No CVE IDs: advisory IDs are fictional. */
export const SAMPLE_ITEMS = [
  {
    summary: 'Deserialization in the import endpoint',
    severity: 'critical', introducedIn: '9.2.0', advisoryId: 'LSA-2026-07', affectsVersions: ['10.0.1'], fixVersions: ['9.7.3', '10.0.2'],
    description: 'Untrusted data sent to the import endpoint is deserialized without type checks. First shipped in 9.2.0. Fixed in 9.7.3 and 10.0.2. Draft advisory: LSA-2026-07.',
  },
  {
    summary: 'Stored XSS in the admin audit view',
    severity: 'high', introducedIn: '9.6.0', advisoryId: 'LSA-2026-06', fixVersions: ['10.0.1'],
    description: 'Audit log entries are rendered without escaping in the admin audit view. First shipped in 9.6.0. Fixed in 10.0.1.',
  },
  {
    summary: 'Path traversal in attachment export',
    severity: 'critical', introducedIn: '9.5.0', advisoryId: 'LSA-2026-05', fixVersions: ['9.7.3', '10.0.2', '9.6.4'], publish: true,
    description: 'The attachment export accepts relative paths. First shipped in 9.5.0. Fixed in 9.7.3 and 10.0.2; 9.6.4 is planned. Advisory LSA-2026-05 was published.',
  },
  {
    summary: 'Open redirect after login',
    severity: 'medium', introducedIn: '10.0.0', fixVersions: ['10.0.2'],
    description: 'The login page redirects to any URL in the next parameter. First shipped in 10.0.0. Fixed in 10.0.2.',
  },
  {
    summary: 'Verbose error reveals the server version',
    severity: 'low', introducedIn: '9.7.0', fixVersions: ['10.1.0'],
    description: 'Error pages show the exact server version. First shipped in 9.7.0. Fix planned in 10.1.0.',
  },
];

/** Whole days to shift the oracle's dates for a load on 'day'. */
export const shiftFor = (day) => daysBetween(DEMO_D0, day);
