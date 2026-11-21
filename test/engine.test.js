// Golden numbers (DESIGN.md §8.2) against the independent Python oracle (research/golden_values.json),
// plus edge cases (§8.3).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseVersion, cmp, lineOf } from '../src/engine/version.js';
import { minusMonths, addDays } from '../src/engine/dates.js';
import { buildProduct } from '../src/engine/lines.js';
import { requiredLines, policyDate, fixPerLine } from '../src/engine/policy.js';
import { coverage } from '../src/engine/coverage.js';
import { affectedVersions, runs, notation, isAffected, countPerLine } from '../src/engine/ranges.js';
import { cveBlock, cveStatus, misclassified } from '../src/engine/cve.js';
import { parseAffectedClaim, parseFixedClaim, checkClaims } from '../src/engine/claims.js';
import { answer } from '../src/engine/answer.js';
import { sampleVersions, sampleLines, DEMO_D0 } from '../src/engine/demo.js';

const G = JSON.parse(readFileSync(new URL('../research/golden_values.json', import.meta.url), 'utf8'));
const REL2_DAY = '2026-12-10';

/** The sample product at the oracle's reference day; after the release step, 9.2.15 and 9.6.4 are released. */
function product(universe) {
  const versions = sampleVersions(DEMO_D0).map((v) =>
    universe === 'REL2' && (v.name === '9.2.15' || v.name === '9.6.4') ? { ...v, released: true } : v);
  return buildProduct(versions, sampleLines(DEMO_D0), universe === 'REL2' ? REL2_DAY : DEMO_D0);
}

test('sample universe matches the oracle: 46 shipped versions with the same release dates', () => {
  const p = product('REL');
  assert.equal(p.universe.length, 46);
  assert.deepEqual(Object.fromEntries(p.universe.map((v) => [v, p.shipped[v]])), G.released);
  for (const l of p.lines.filter((x) => x.released)) {
    assert.equal(l.firstRelease, G.lines[l.line].firstRelease, `first release of ${l.line}`);
    assert.equal(l.type, G.lines[l.line].type);
    assert.equal(l.endOfSupport, G.lines[l.line].endOfSupport);
  }
  assert.deepEqual(Object.keys(G.planned).sort(), Object.keys(p.planned).sort());
  for (const [v, d] of Object.entries(G.planned)) assert.equal(p.planned[v], d);
});

for (const c of G.cases) {
  test(`golden case ${c.name}`, () => {
    const p = product(c.universe);
    // The oracle's "today" is 2026-12-01 even after the release step (only the release dates change).
    const cov = coverage(p, { severity: c.severity, introducedIn: c.introducedIn, fixes: c.fixes, exemptions: c.exemptions.map((line) => ({ line, reason: 'test' })) }, {}, DEMO_D0);
    assert.equal(cov.policyDate, c.coverage.policyDate, 'policy date');
    assert.equal(cov.windowStart, c.coverage.windowStart, 'window start');
    assert.equal(cov.overall, c.coverage.overall, 'overall');
    assert.deepEqual(cov.gaps, c.coverage.gaps, 'gaps');
    const released = cov.rows.filter((r) => r.need !== 'not released');
    assert.deepEqual(released.map((r) => r.line), Object.keys(c.coverage.rows), 'lines');
    for (const r of released) {
      const o = c.coverage.rows[r.line];
      assert.deepEqual([r.status, r.need, r.why, r.fix], [o.status, o.need, o.why, o.fix], `row ${r.line}`);
    }
    const ctx = { introducedIn: c.introducedIn, fixes: c.fixes, shipped: p.shipped };
    const aff = affectedVersions(p.universe, ctx);
    assert.deepEqual(aff, c.affected, 'affected versions');
    const segs = runs(p.universe, ctx);
    assert.deepEqual(segs, c.ranges, 'ranges');
    assert.equal(notation(segs), c.notation);
    const block = cveBlock(segs);
    assert.deepEqual(block, c.block, 'CVE block');
    assert.equal(misclassified(block, p.universe, (v) => isAffected(v, ctx)).length, c.mismatches);
    const rowStatus = Object.fromEntries(cov.rows.map((r) => [r.line, r.status]));
    for (const [v, [status, reason]] of Object.entries(c.answers)) assert.deepEqual(answer(v, ctx, rowStatus), { status, reason }, `answer ${v}`);
  });
}

test('stale published records after 9.2.15 and 9.6.4 are released', () => {
  const before = product('REL');
  const after = product('REL2');
  const lrk1 = cveBlock(runs(before.universe, { introducedIn: '9.2.0', fixes: { '9.7': '9.7.3', '10.0': '10.0.2' }, shipped: before.shipped }));
  const fx1b = { '9.7': '9.7.3', '10.0': '10.0.2', '9.2': '9.2.15', '9.6': '9.6.4' };
  assert.deepEqual(misclassified(lrk1, after.universe, (v) => isAffected(v, { introducedIn: '9.2.0', fixes: fx1b, shipped: after.shipped })), G.stale['LRK-1']);
  const fx3 = { '9.7': '9.7.3', '10.0': '10.0.2', '9.6': '9.6.4' };
  const lrk3 = cveBlock(runs(before.universe, { introducedIn: '9.5.0', fixes: fx3, shipped: before.shipped }));
  assert.deepEqual(misclassified(lrk3, after.universe, (v) => isAffected(v, { introducedIn: '9.5.0', fixes: fx3, shipped: after.shipped })), G.stale['LRK-3']);
});

test('advisory claims: draft A and draft B on LRK-1', () => {
  const p = product('REL');
  const fixes = { '9.7': '9.7.3', '10.0': '10.0.2' };
  const affected = affectedVersions(p.universe, { introducedIn: '9.2.0', fixes, shipped: p.shipped });
  for (const [name, claim] of [['draft A', '< 10.0.2'], ['draft B', '10.0.0 - 10.0.1']]) {
    const parsed = parseAffectedClaim(claim);
    assert.ok(parsed.ok, parsed.error);
    const r = checkClaims({ universe: p.universe, affected, terms: parsed.terms, claimedFixed: parseFixedClaim('10.0.2').versions, fixes, shipped: p.shipped });
    const o = G.claims.find((x) => x.name === name);
    assert.deepEqual([r.falseAlarms, r.misses, r.fixedNotListed, r.listedNotFixed], [o.falseAlarms, o.misses, o.fixedNotListed, o.listedNotFixed], name);
  }
  const b = checkClaims({ universe: p.universe, affected, terms: parseAffectedClaim('10.0.0 - 10.0.1').terms, claimedFixed: ['10.0.2'], fixes, shipped: p.shipped });
  assert.deepEqual(b.missesPerLine, { 9.2: 15, 9.5: 7, 9.6: 4, 9.7: 3 });
});

test('policy templates on LRK-1', () => {
  const p = product('REL');
  for (const [tpl, expected] of Object.entries(G.templates)) {
    const { needs } = requiredLines({ lines: p.lines.filter((l) => l.released), severity: 'critical', introducedIn: '9.2.0', policyDate: '2026-11-25', template: tpl });
    const required = Object.entries(needs).filter(([, n]) => n.need === 'required').map(([l]) => l);
    assert.deepEqual(required, Object.entries(expected).filter(([, n]) => n === 'required').map(([l]) => l), tpl);
  }
});

test('calendar months clamp to the month end', () => {
  for (const [d, m, expected] of G.minusMonths) assert.equal(minusMonths(d, m), expected, `${d} - ${m}`);
});

test('grammar rejects what is not MAJOR.MINOR.PATCH, with the oracle message', () => {
  for (const [bad, msg] of G.rejected) assert.throws(() => parseVersion(bad), { message: msg });
  assert.equal(cmp('9.10.0', '9.9.0'), 1);
  assert.equal(cmp('10.0.0', '9.99.99'), 1);
  assert.equal(cmp(' 9.2.1 ', '9.2.1'), 0);
  assert.equal(lineOf('10.0.2'), '10.0');
});

test('a version released early with a later planned date counts as shipped', () => {
  const versions = sampleVersions(DEMO_D0).map((v) => (v.name === '9.6.4' ? { ...v, released: true } : v));
  const p = buildProduct(versions, sampleLines(DEMO_D0), DEMO_D0);
  assert.ok('9.6.4' in p.shipped);
  assert.ok(!('9.6.4' in p.planned));
});

test('feature-release-only warning (R13)', () => {
  const p = buildProduct(sampleVersions(DEMO_D0), sampleLines(DEMO_D0), DEMO_D0);
  const lrk5 = coverage(p, { severity: 'low', introducedIn: '9.7.0', fixVersions: ['10.1.0'] });
  assert.ok(lrk5.warnings.some((w) => w.startsWith('10.1.0 is a feature release')));
  assert.equal(lrk5.rows.find((r) => r.line === '10.1').status, 'not released');
  assert.equal(lrk5.overall, 'gaps');
  assert.deepEqual(lrk5.gaps, ['10.0']);
  const lrk1 = coverage(p, { severity: 'critical', introducedIn: '9.2.0', fixVersions: ['9.7.3', '10.0.2'] });
  assert.equal(lrk1.warnings.length, 0);
});

test('edge cases from DESIGN.md §8.3', () => {
  const p = buildProduct(sampleVersions(DEMO_D0), sampleLines(DEMO_D0), DEMO_D0);
  // High severity: supported LTS is recommended, not required.
  const high = coverage(p, { severity: 'high', introducedIn: '9.2.0', fixVersions: ['10.0.2'] });
  assert.equal(high.rows.find((r) => r.line === '9.2').status, 'recommended');
  // Several fix versions on one line: the earliest wins; a fix on a line older than the introducing line is ignored.
  const fx = fixPerLine(['9.7.3', '9.7.2', '8.19.12'], '9.2.0');
  assert.deepEqual(fx.fixes, { 9.7: '9.7.2' });
  assert.equal(fx.warnings.length, 1);
  // A line first shipped after the policy date without a fix version is wholly affected and missing.
  const withLine = buildProduct([...sampleVersions(DEMO_D0).map((v) => (v.name === '10.1.0' ? { ...v, released: true } : v))], sampleLines(DEMO_D0), addDays(DEMO_D0, 60));
  const c = coverage(withLine, { severity: 'critical', introducedIn: '9.2.0', fixes: { '9.7': '9.7.3', '10.0': '10.0.2' } }, {}, DEMO_D0);
  const r101 = c.rows.find((r) => r.line === '10.1');
  assert.deepEqual([r101.status, r101.why], ['missing', 'line first shipped after the fix was released, so it must contain the fix']);
  assert.deepEqual(c.gaps, ['9.2', '9.6', '10.1']);
  const st = Object.fromEntries(c.rows.map((r) => [r.line, r.status]));
  assert.equal(answer('10.1.0', { introducedIn: '9.2.0', fixes: { '9.7': '9.7.3', '10.0': '10.0.2' }, shipped: withLine.shipped }, st).reason,
    'no fix on 10.1 (policy gap: this line needs a fix); no newer line has a fixed version yet');
  // No affected versions: empty block with defaultStatus unaffected.
  assert.deepEqual(cveBlock([]), { versions: [], defaultStatus: 'unaffected' });
  // Evaluator: lessThanOrEqual, unsorted changes, single version, no defaultStatus.
  const blk = { versions: [{ version: '1.0.0', lessThanOrEqual: '1.9.0', status: 'affected', changes: [{ at: '1.5.0', status: 'unaffected' }, { at: '1.2.0', status: 'unknown' }] }, { version: '3.0.0', status: 'affected' }] };
  assert.equal(cveStatus('1.1.0', blk), 'affected');
  assert.equal(cveStatus('1.3.0', blk), 'unknown');
  assert.equal(cveStatus('1.9.0', blk), 'unaffected');
  assert.equal(cveStatus('3.0.0', blk), 'affected');
  assert.equal(cveStatus('2.0.0', blk), 'unknown');
  // Policy date with no released fix is today.
  assert.equal(policyDate({}, p.shipped, DEMO_D0), DEMO_D0);
  assert.deepEqual(countPerLine(['9.2.1', '9.2.2', '10.0.0'], ['9.2', '9.5', '10.0']), { 9.2: 2, 9.5: 0, '10.0': 1 });
});

test('claim grammar: every form, and errors an agent can act on', () => {
  const ok = (s, echo) => {
    const r = parseAffectedClaim(s);
    assert.ok(r.ok, `${s}: ${r.error}`);
    if (echo) assert.equal(r.echo, echo);
  };
  ok('[9.2.0, 9.7.3)', '[9.2.0, 9.7.3)');
  ok('[9.2.0, 9.7.2]', '[9.2.0, 9.7.2]');
  ok('< 10.0.2', '< 10.0.2');
  ok('<= 10.0.1', '<= 10.0.1');
  ok('>= 9.2.0 < 9.7.3', '[9.2.0, 9.7.3)');
  ok('>= 9.2.0 <= 9.7.2', '[9.2.0, 9.7.2]');
  ok('10.0.0 - 10.0.1', '[10.0.0, 10.0.1]');
  ok('10.0.1', '10.0.1');
  ok('all', 'all');
  ok('[9.2.0, 9.7.3) ∪ [10.0.0, 10.0.2); 8.19.1');
  for (const bad of ['', '10.0.x', '>= 9.2.0', '9.7.3 - 9.2.0', '[9.2, 9.7.3)', 'before 10.0.2']) {
    const r = parseAffectedClaim(bad);
    assert.equal(r.ok, false, bad);
    assert.ok(r.error.length > 10);
  }
  assert.equal(parseFixedClaim('10.0.2, 9.7.3').versions.join(','), '9.7.3,10.0.2');
  assert.equal(parseFixedClaim('').versions.length, 0);
  assert.equal(parseFixedClaim('10.0.x').ok, false);
});

test('property: the evaluator agrees with the affected predicate on random fix sets and universes', () => {
  let seed = 7;
  const rnd = (n) => ((seed = (seed * 1103515245 + 12345) % 2147483648) % n);
  for (let k = 0; k < 400; k++) {
    const shipped = {};
    const nLines = 2 + rnd(7);
    const lines = [];
    for (let i = 0; i < nLines; i++) {
      const line = `${1 + Math.floor(i / 3)}.${i % 3}`;
      lines.push(line);
      const n = 1 + rnd(20);
      for (let p2 = 0; p2 < n; p2++) shipped[`${line}.${p2}`] = '2026-01-01';
    }
    const universe = Object.keys(shipped).sort(cmp);
    const fixes = {};
    for (const line of lines) if (rnd(2)) fixes[line] = `${line}.${rnd(25)}`;
    const introducedIn = universe[rnd(universe.length)];
    const ctx = { introducedIn, fixes, shipped };
    const segs = runs(universe, ctx);
    assert.equal(misclassified(cveBlock(segs), universe, (v) => isAffected(v, ctx)).length, 0);
    for (let i = 1; i < segs.length; i++) {
      const between = universe.filter((v) => cmp(v, segs[i - 1][1]) >= 0 && cmp(v, segs[i][0]) < 0);
      assert.ok(between.some((v) => !isAffected(v, ctx)), 'ranges are minimal');
    }
  }
});
