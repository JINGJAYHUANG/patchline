// Patchline's services: read the product's Jira versions, compute coverage, ranges and answers with the pure
// engine, and record what people decide (vulnerability records, exemptions, published blocks, backports).
// People act as themselves; issue-property writes and triggers run as the app.

import { buildProduct } from '../engine/lines.js';
import { coverage } from '../engine/coverage.js';
import { affectedVersions, runs, notation, isAffected, countPerLine } from '../engine/ranges.js';
import { cveBlock, misclassified } from '../engine/cve.js';
import { parseAffectedClaim, parseFixedClaim, checkClaims } from '../engine/claims.js';
import { answer } from '../engine/answer.js';
import { parseVersion, tryParse, lineOf, cmp, cmpLine } from '../engine/version.js';
import { todayIso } from '../engine/dates.js';
import { SEVERITIES, TEMPLATES, DEFAULT_PARAMS } from '../engine/policy.js';
import * as jira from '../platform/jira.js';
import * as store from '../store/kv.js';

export const todayUtc = () => todayIso();
const ISSUE_KEY = /^[A-Z][A-Z0-9_]+-\d+$/;
const clip = (s, n) => String(s ?? '').trim().slice(0, n);

// ---------------- product settings ----------------

export async function productSettings(projectKey) {
  const stored = await store.getProduct(projectKey);
  return {
    projectKey,
    template: TEMPLATES.includes(stored?.template) ? stored.template : 'lts-window',
    params: { ...DEFAULT_PARAMS, ...(stored?.params ?? {}) },
    lines: stored?.lines ?? [],
    latestOnlyConfirmedOn: stored?.latestOnlyConfirmedOn ?? null,
    sample: Boolean(stored?.sample),
    stored: Boolean(stored),
  };
}

/** The product as Patchline sees it today: Jira versions grouped into lines, plus the settings. */
export async function productView(projectKey, { asApp = false, today = todayUtc() } = {}) {
  const settings = await productSettings(projectKey);
  const got = await jira.listVersions(projectKey, { asApp });
  if (!got.ok) return { ok: false, status: got.status, error: `Could not read the versions of ${projectKey}: ${got.error}` };
  const product = buildProduct(got.versions, settings.lines, today);
  return { ok: true, settings, product, versions: got.versions };
}

/** Saves line types, LTS end dates and the policy template for a project. */
export async function saveProductSettings({ projectKey, template, lines, featureWindowMonths, n, confirmLatestOnly }) {
  const key = clip(projectKey, 20).toUpperCase();
  if (!key) return { ok: false, error: 'Choose a Jira project.' };
  if (!(await jira.hasProjectPermission(key, 'ADMINISTER_PROJECTS'))) {
    return { ok: false, error: `You need Administer Projects permission on ${key} to change its Patchline settings.` };
  }
  const current = await productSettings(key);
  const tpl = template ?? current.template;
  if (!TEMPLATES.includes(tpl)) return { ok: false, error: `Template must be one of ${TEMPLATES.join(', ')}.` };
  let confirmed = current.latestOnlyConfirmedOn;
  if (tpl === 'latest-only' && !confirmed) {
    if (!confirmLatestOnly) {
      return { ok: false, error: 'The latest-only policy needs a confirmation: earlier users can get the latest version free of charge and without extra costs to adjust their environment (CRA Art. 13(10)).' };
    }
    confirmed = todayUtc();
  }
  const cleanLines = [];
  for (const l of lines ?? current.lines) {
    const line = String(l.line ?? '').trim();
    if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(line)) return { ok: false, error: `'${line}' is not a release line (MAJOR.MINOR).` };
    const type = l.type === 'lts' ? 'lts' : 'feature';
    const eos = type === 'lts' && l.endOfSupport ? String(l.endOfSupport).slice(0, 10) : null;
    if (eos && !/^\d{4}-\d{2}-\d{2}$/.test(eos)) return { ok: false, error: `End of support for ${line} must be a date (YYYY-MM-DD).` };
    cleanLines.push({ line, type, endOfSupport: eos });
  }
  const params = { ...current.params };
  if (featureWindowMonths !== undefined) params.featureWindowMonths = Math.max(1, Math.min(36, Number(featureWindowMonths) || 6));
  if (n !== undefined) params.n = Math.max(1, Math.min(12, Number(n) || 3));
  await store.saveProduct({ projectKey: key, template: tpl, params, lines: cleanLines, latestOnlyConfirmedOn: confirmed, sample: current.sample });
  await recomputeProject(key, { asApp: false });
  return { ok: true, settings: await productSettings(key) };
}

// ---------------- evaluation ----------------

/** Fix versions of the work item and of the backport items Patchline created for it. */
async function fixVersionsOf(vuln, item, { asApp }) {
  const out = [...item.fixVersions];
  for (const key of vuln.backportKeys ?? []) {
    const got = await jira.getItem(key, { asApp });
    if (got.ok) out.push(...got.item.fixVersions);
  }
  return out;
}

/** Everything Patchline computes for one vulnerability record. */
export async function evaluate(vuln, { asApp = false, today = todayUtc() } = {}) {
  const got = await jira.getItem(vuln.issueKey, { asApp });
  if (!got.ok) {
    const masked = !asApp && (got.status === 403 || got.status === 404);
    return { ok: false, status: got.status, error: masked ? 'No Patchline record found, or you cannot view it.' : `Could not read ${vuln.issueKey} (HTTP ${got.status}).` };
  }
  const item = got.item;
  const pv = await productView(vuln.projectKey, { asApp, today });
  if (!pv.ok) {
    const masked = !asApp && (pv.status === 403 || pv.status === 404);
    return masked ? { ok: false, status: pv.status, error: 'No Patchline record found, or you cannot view it.' } : pv;
  }
  const { product, settings } = pv;
  const fixVersions = await fixVersionsOf(vuln, item, { asApp });
  const cov = coverage(product, { severity: vuln.severity, introducedIn: vuln.introducedIn, fixVersions, exemptions: vuln.exemptions ?? [] }, settings, today);
  const ctx = { introducedIn: vuln.introducedIn, fixes: cov.fixes, shipped: product.shipped };
  const affected = affectedVersions(product.universe, ctx);
  const segs = runs(product.universe, ctx);
  const block = cveBlock(segs);
  const selfCheck = misclassified(block, product.universe, (v) => isAffected(v, ctx));
  const stale = vuln.published ? misclassified(vuln.published.block, product.universe, (v) => isAffected(v, ctx)) : [];
  const affectedSet = new Set(affected);
  return {
    ok: true,
    vuln,
    item,
    settings,
    product,
    ctx,
    coverage: cov,
    affected,
    perLine: countPerLine(affected, product.lines.map((l) => l.line)),
    ranges: segs,
    notation: notation(segs) || 'none',
    block,
    selfCheckMismatches: selfCheck,
    stale,
    affectsField: { listed: item.affectsVersions.filter((v) => affectedSet.has(v)).length, total: affected.length },
    rowStatus: Object.fromEntries(cov.rows.map((r) => [r.line, r.status])),
  };
}

const propertyOf = (ev) => ({
  coverage: ev.coverage.overall,
  gaps: ev.coverage.gaps.length,
  severity: ev.vuln.severity,
  affected: ev.affected.length,
  stale: ev.stale.length ? 'yes' : 'no',
});

/** Stores the cached result and the JQL property. */
async function writeCache(ev) {
  const cache = { overall: ev.coverage.overall, gaps: ev.coverage.gaps, scheduled: ev.coverage.scheduled, affected: ev.affected.length, notation: ev.notation, stale: ev.stale, on: new Date().toISOString() };
  const latest = (await store.getVuln(ev.vuln.issueKey)) ?? ev.vuln;
  await store.saveVuln({ ...latest, cache });
  await jira.setProperty(ev.vuln.issueKey, propertyOf(ev));
  return cache;
}

/** Recomputes every record in a project (after a version event or a settings change). */
export async function recomputeProject(projectKey, { asApp = true } = {}) {
  const results = [];
  for (const vuln of await store.listVulns(projectKey)) {
    const ev = await evaluate(vuln, { asApp });
    if (!ev.ok) {
      results.push({ issueKey: vuln.issueKey, ok: false, error: ev.error });
      continue;
    }
    const wasStale = (vuln.cache?.stale ?? []).join(',');
    await writeCache(ev);
    if (ev.stale.length && ev.stale.join(',') !== wasStale) {
      try {
        await notifyStale(ev);
      } catch (error) {
        console.log(`notify ${vuln.issueKey} failed: ${error?.message}`);
      }
    }
    results.push({ issueKey: vuln.issueKey, ok: true, overall: ev.coverage.overall, stale: ev.stale });
  }
  return results;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** One comment per new stale state of a published record (R10). Several version events arrive at once when
 *  versions are released, so a short KVS lock lets only one invocation comment. */
async function notifyStale(ev) {
  const id = `stale:${ev.stale.join(',')}`;
  if ((await store.getNotified(ev.vuln.issueKey)).includes(id)) return;
  const token = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const lockKey = `${ev.vuln.issueKey}:${id}`.replace(/[^a-zA-Z0-9:._#-]/g, '_').slice(0, 400);
  await store.setLock(lockKey, token);
  await sleep(1500);
  if ((await store.getLock(lockKey)) !== token) return;
  const done = await store.getNotified(ev.vuln.issueKey);
  if (done.includes(id)) return;
  const name = ev.vuln.advisoryId || ev.vuln.cveId || ev.vuln.issueKey;
  const detail = ev.stale.map((v) => (isAffected(v, ev.ctx) ? `${v} is affected but the record does not say so` : `${v} contains the fix but the record calls it affected`)).join('; ');
  await jira.addComment(ev.vuln.issueKey, `Patchline: the published record of ${name} is out of date. ${detail}. Corrected ranges: ${ev.notation}.`, { asApp: true });
  await store.setNotified(ev.vuln.issueKey, [...done, id]);
}

// ---------------- references ----------------

/** A record from a work-item key, an advisory ID or a CVE ID. */
export async function resolveRef(ref) {
  const s = String(ref ?? '').trim();
  if (!s) return null;
  if (ISSUE_KEY.test(s.toUpperCase())) {
    const direct = await store.getVuln(s.toUpperCase());
    if (direct) return direct;
    const parent = await store.vulnForBackport(s.toUpperCase());
    if (parent) return store.getVuln(parent);
  }
  const want = s.toUpperCase();
  for (const projectKey of await store.listProductKeys()) {
    for (const v of await store.listVulns(projectKey)) {
      if ((v.advisoryId ?? '').toUpperCase() === want || (v.cveId ?? '').toUpperCase() === want) return v;
    }
  }
  return null;
}

// ---------------- views and outputs ----------------

export function coverageOutput(ev) {
  return {
    workItem: ev.vuln.issueKey,
    summary: ev.item.summary,
    advisoryId: ev.vuln.advisoryId ?? null,
    cveId: ev.vuln.cveId ?? null,
    severity: ev.vuln.severity,
    introducedIn: ev.vuln.introducedIn,
    template: ev.settings.template,
    policyDate: ev.coverage.policyDate,
    windowStart: ev.coverage.windowStart,
    overall: ev.coverage.overall,
    missingLines: ev.coverage.gaps,
    scheduledLines: ev.coverage.scheduled,
    lines: ev.coverage.rows.map((r) => ({ line: r.line, type: r.type, need: r.need, status: r.status, fixVersion: r.fix, reason: r.why, ...(r.exemptReason ? { exemptReason: r.exemptReason } : {}) })),
    warnings: [...ev.coverage.warnings, ...(ev.stale.length ? [`published record is stale for ${ev.stale.join(', ')}`] : [])],
    ignoredVersions: ev.product.ignored,
  };
}

export function rangesOutput(ev, format = 'both') {
  const f = ['interval', 'cve', 'both'].includes(format) ? format : 'both';
  return {
    workItem: ev.vuln.issueKey,
    advisoryId: ev.vuln.advisoryId ?? null,
    affectedCount: ev.affected.length,
    affectedPerLine: ev.perLine,
    ...(f !== 'cve' ? { interval: ev.notation } : {}),
    ...(f !== 'interval' ? { cveVersions: ev.block } : {}),
    selfCheck: ev.selfCheckMismatches.length ? `mismatch for ${ev.selfCheckMismatches.join(', ')}` : `0 mismatches over ${ev.product.universe.length} shipped versions`,
    stale: ev.stale.length ? { stale: true, versions: ev.stale, published: ev.vuln.published } : { stale: false },
  };
}

export function versionAnswer(ev, version) {
  const v = String(version ?? '').trim();
  if (!tryParse(v)) return { ok: false, error: `'${v}' is not MAJOR.MINOR.PATCH. Give an exact version such as 9.7.1.` };
  const a = answer(v, ev.ctx, ev.rowStatus);
  const line = lineOf(v);
  return {
    workItem: ev.vuln.issueKey,
    advisoryId: ev.vuln.advisoryId ?? null,
    version: v,
    status: a.status,
    reason: a.reason,
    lineStatus: ev.rowStatus[line] ?? null,
    policyGap: ev.rowStatus[line] === 'missing',
  };
}

/** The full view for the work item panel. */
export function panelView(ev) {
  return {
    ...coverageOutput(ev),
    ranges: rangesOutput(ev),
    affectsField: ev.affectsField,
    exemptions: ev.vuln.exemptions ?? [],
    backportKeys: ev.vuln.backportKeys ?? [],
    published: ev.vuln.published ?? null,
    claims: ev.vuln.claims ?? null,
    lineNames: ev.product.lines.map((l) => l.line),
    plannedByLine: Object.fromEntries(ev.product.lines.map((l) => [l.line, Object.keys(ev.product.planned).filter((p) => lineOf(p) === l.line).sort(cmp)])),
  };
}

// ---------------- writes ----------------

export async function setVulnerability({ issueKey, severity, introducedIn, advisoryId, cveId, sample = false }) {
  const key = clip(issueKey, 40).toUpperCase();
  if (!ISSUE_KEY.test(key)) return { ok: false, error: 'Give the work item key, for example LRK-1.' };
  const sev = String(severity ?? '').trim().toLowerCase();
  if (!SEVERITIES.includes(sev)) return { ok: false, error: `Severity must be one of ${SEVERITIES.join(', ')}.` };
  const intro = String(introducedIn ?? '').trim();
  try {
    parseVersion(intro);
  } catch (e) {
    return { ok: false, error: `${e.message}. "Introduced in" is the version where the vulnerable code first shipped.` };
  }
  const got = await jira.getItem(key);
  if (!got.ok) return { ok: false, error: `Could not read ${key} (HTTP ${got.status}).` };
  if (!(await jira.hasIssuePermission(key, 'EDIT_ISSUES'))) {
    return { ok: false, error: `You need permission to edit ${key} to save a Patchline record.` };
  }
  const existing = (await store.getVuln(key)) ?? {};
  const vuln = {
    ...existing,
    issueKey: key,
    issueId: got.item.id,
    projectKey: got.item.projectKey,
    severity: sev,
    introducedIn: intro,
    advisoryId: clip(advisoryId, 40) || existing.advisoryId || null,
    cveId: clip(cveId, 30).toUpperCase() || existing.cveId || null,
    exemptions: existing.exemptions ?? [],
    backportKeys: existing.backportKeys ?? [],
    sample: existing.sample ?? sample,
  };
  if (!(await store.getProduct(vuln.projectKey))) await store.saveProduct({ ...(await productSettings(vuln.projectKey)), projectKey: vuln.projectKey });
  await store.saveVuln(vuln);
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev;
  await writeCache(ev);
  return { ok: true, saved: { workItem: key, severity: sev, introducedIn: intro, advisoryId: vuln.advisoryId, cveId: vuln.cveId }, coverage: coverageOutput(ev) };
}

export async function recordExemption({ issueKey, line, reason }) {
  const vuln = await resolveRef(issueKey);
  if (!vuln) return { ok: false, error: `No Patchline record on ${issueKey}. Set the vulnerability first.` };
  const got = await jira.getItem(vuln.issueKey);
  if (!got.ok) {
    const masked = got.status === 403 || got.status === 404;
    return { ok: false, error: masked ? `No Patchline record on ${issueKey}. Set the vulnerability first.` : `Could not read ${vuln.issueKey} (HTTP ${got.status}).` };
  }
  if (!(await jira.hasIssuePermission(vuln.issueKey, 'EDIT_ISSUES'))) {
    return { ok: false, error: `You need permission to edit ${vuln.issueKey} to record an exemption.` };
  }
  const why = clip(reason, 300);
  if (!why) return { ok: false, error: 'Give the reason for the exemption (up to 300 characters).' };
  const ln = String(line ?? '').trim();
  const pv = await productView(vuln.projectKey);
  if (!pv.ok) return pv;
  if (!pv.product.lines.some((l) => l.line === ln)) return { ok: false, error: `'${ln}' is not a release line of ${vuln.projectKey}. Lines: ${pv.product.lines.map((l) => l.line).join(', ')}.` };
  const exemptions = (vuln.exemptions ?? []).filter((e) => e.line !== ln).concat({ line: ln, reason: why, on: todayUtc() });
  const next = { ...vuln, exemptions };
  await store.saveVuln(next);
  await jira.addComment(vuln.issueKey, `Patchline: line ${ln} exempted from the fix policy. Reason: ${why}`);
  const ev = await evaluate(next);
  if (!ev.ok) return ev;
  await writeCache(ev);
  return { ok: true, line: ln, status: ev.rowStatus[ln], overall: ev.coverage.overall };
}

export async function markPublished({ issueKey }) {
  const vuln = await resolveRef(issueKey);
  if (!vuln) return { ok: false, error: `No Patchline record on ${issueKey}.` };
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev.status === 403 || ev.status === 404 ? { ok: false, error: `No Patchline record on ${issueKey}.` } : ev;
  if (!(await jira.hasIssuePermission(vuln.issueKey, 'EDIT_ISSUES'))) {
    return { ok: false, error: `You need permission to edit ${vuln.issueKey} to mark its record as published.` };
  }
  if (ev.selfCheckMismatches.length) return { ok: false, error: `The computed block does not pass its self-check for ${ev.selfCheckMismatches.join(', ')}; nothing was stored.` };
  const published = { block: ev.block, notation: ev.notation, on: todayUtc() };
  const next = { ...vuln, published };
  await store.saveVuln(next);
  await store.setNotified(vuln.issueKey, []);
  const ev2 = await evaluate(next);
  if (ev2.ok) await writeCache(ev2);
  return { ok: true, workItem: vuln.issueKey, published };
}

export async function createBackports({ issueKey, lines, createMissingVersions = false }) {
  const vuln = await resolveRef(issueKey);
  if (!vuln) return { ok: false, error: `No Patchline record on ${issueKey}.` };
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev.status === 403 || ev.status === 404 ? { ok: false, error: `No Patchline record on ${issueKey}.` } : ev;
  if (!(await jira.hasIssuePermission(vuln.issueKey, 'EDIT_ISSUES'))) {
    return { ok: false, error: `You need permission to edit ${vuln.issueKey} to create backports for it.` };
  }
  const wanted = String(lines ?? '').split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean);
  const targets = wanted.length ? wanted : ev.coverage.gaps;
  if (!targets.length) return { ok: true, created: [], message: 'No line is missing a fix.' };
  const project = await jira.getProject(vuln.projectKey);
  const created = [];
  const notes = [];
  const backportKeys = [...(vuln.backportKeys ?? [])];
  for (const ln of targets) {
    const row = ev.coverage.rows.find((r) => r.line === ln);
    if (!row) {
      notes.push(`${ln} is not a release line of ${vuln.projectKey}`);
      continue;
    }
    if (row.fix) {
      notes.push(`${ln} already has fix version ${row.fix}`);
      continue;
    }
    let target = Object.keys(ev.product.planned).filter((p) => lineOf(p) === ln).sort(cmp)[0] ?? null;
    if (!target && createMissingVersions && project.ok) {
      const patches = [...Object.keys(ev.product.shipped), ...Object.keys(ev.product.planned)].filter((v) => lineOf(v) === ln).map((v) => parseVersion(v)[2]);
      const name = `${ln}.${Math.max(-1, ...patches) + 1}`;
      const made = await jira.createVersion({ projectId: project.id, name, released: false, description: `Created by Patchline for a backport of ${vuln.issueKey}` });
      if (made.ok) target = name;
      else notes.push(`could not create version ${name}: ${made.error}`);
    }
    const res = await jira.createItem({
      projectKey: vuln.projectKey,
      summary: `Backport to ${ln}: ${ev.item.summary}`,
      description: `Backport of ${vuln.issueKey}${vuln.advisoryId ? ` (${vuln.advisoryId})` : ''} to release line ${ln}. Created by Patchline.`,
      fixVersions: target ? [target] : [],
      labels: ['security', 'backport'],
    });
    if (!res.ok) {
      notes.push(`Jira did not create the backport for ${ln}: ${res.error}`);
      continue;
    }
    await jira.linkItems(vuln.issueKey, res.key);
    backportKeys.push(res.key);
    created.push({ workItem: res.key, line: ln, fixVersion: target });
    if (!target) notes.push(`no planned version on ${ln}; none set`);
  }
  if (!created.length) return { ok: true, created, notes, overall: ev.coverage.overall };
  const next = { ...vuln, backportKeys };
  await store.saveVuln(next);
  const ev2 = await evaluate(next);
  if (ev2.ok) await writeCache(ev2);
  return { ok: true, created, notes, overall: ev2.ok ? ev2.coverage.overall : null };
}

export async function checkAdvisory({ ref, affectedClaim, fixedClaim, save = false }) {
  const vuln = await resolveRef(ref);
  if (!vuln) return { ok: false, error: `No Patchline record for "${ref}".` };
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev.status === 403 || ev.status === 404 ? { ok: false, error: `No Patchline record for "${ref}".` } : ev;
  const a = parseAffectedClaim(affectedClaim);
  if (!a.ok) return { ok: false, error: a.error };
  const f = parseFixedClaim(fixedClaim);
  if (!f.ok) return { ok: false, error: f.error };
  const r = checkClaims({ universe: ev.product.universe, affected: ev.affected, terms: a.terms, claimedFixed: f.versions, fixes: ev.coverage.fixes, shipped: ev.product.shipped });
  let saved = false;
  if (save && (await jira.hasIssuePermission(vuln.issueKey, 'EDIT_ISSUES'))) {
    await store.saveVuln({ ...vuln, claims: { affectedClaim: String(affectedClaim), fixedClaim: String(fixedClaim ?? ''), on: todayUtc() } });
    saved = true;
  }
  return {
    ok: true,
    workItem: vuln.issueKey,
    saved,
    parsedAffected: a.echo,
    parsedFixed: f.versions,
    misses: r.misses,
    missesPerLine: r.missesPerLine,
    falseAlarms: r.falseAlarms,
    fixedNotListed: r.fixedNotListed,
    listedNotFixed: r.listedNotFixed,
    computed: ev.notation,
    verdict: r.misses.length ? `misses ${r.misses.length} affected shipped versions` : r.falseAlarms.length ? `${r.falseAlarms.length} false alarms` : r.fixedNotListed.length ? 'fixed versions missing' : 'matches the computed ranges',
  };
}

// ---------------- lists ----------------

const ORDER = { gaps: 0, scheduled: 1, complete: 2 };

export async function listGaps({ projectKey, severity, includeScheduled = false } = {}) {
  const projects = projectKey ? [String(projectKey).toUpperCase()] : await store.listProductKeys();
  const rows = [];
  for (const pk of projects) {
    for (const vuln of await store.listVulns(pk)) {
      if (severity && vuln.severity !== String(severity).toLowerCase()) continue;
      const ev = await evaluate(vuln);
      if (!ev.ok) {
        if (ev.status === 403 || ev.status === 404) continue;
        rows.push({ workItem: vuln.issueKey, error: ev.error });
        continue;
      }
      if (ev.coverage.overall === 'complete' || (ev.coverage.overall === 'scheduled' && !includeScheduled)) continue;
      rows.push({ workItem: vuln.issueKey, summary: ev.item.summary, advisoryId: vuln.advisoryId ?? null, severity: vuln.severity, overall: ev.coverage.overall, missingLines: ev.coverage.gaps, scheduledLines: ev.coverage.scheduled, stale: ev.stale });
    }
  }
  rows.sort((a, b) => (ORDER[a.overall] ?? 9) - (ORDER[b.overall] ?? 9));
  return { count: rows.length, items: rows };
}

/** The Patchline page: products, their lines and every record with its cached state. */
export async function portfolio() {
  const products = [];
  for (const pk of await store.listProductKeys()) {
    const pv = await productView(pk);
    if (!pv.ok && (pv.status === 403 || pv.status === 404)) continue;
    const vulns = [];
    for (const vuln of await store.listVulns(pk)) {
      const ev = await evaluate(vuln);
      if (ev.ok) {
        vulns.push({ workItem: vuln.issueKey, summary: ev.item.summary, advisoryId: vuln.advisoryId ?? null, severity: vuln.severity, overall: ev.coverage.overall, missingLines: ev.coverage.gaps, scheduledLines: ev.coverage.scheduled, affected: ev.affected.length, notation: ev.notation, stale: ev.stale });
      } else if (ev.status !== 403 && ev.status !== 404) {
        vulns.push({ workItem: vuln.issueKey, error: ev.error });
      }
    }
    vulns.sort((a, b) => (ORDER[a.overall] ?? 9) - (ORDER[b.overall] ?? 9) || String(a.workItem).localeCompare(String(b.workItem), undefined, { numeric: true }));
    products.push({
      projectKey: pk,
      settings: pv.ok ? pv.settings : await productSettings(pk),
      lines: pv.ok ? pv.product.lines : [],
      ignored: pv.ok ? pv.product.ignored : [],
      shippedCount: pv.ok ? pv.product.universe.length : 0,
      plannedCount: pv.ok ? Object.keys(pv.product.planned).length : 0,
      error: pv.ok ? null : pv.error,
      vulns,
      counts: { gaps: vulns.filter((v) => v.overall === 'gaps').length, scheduled: vulns.filter((v) => v.overall === 'scheduled').length, complete: vulns.filter((v) => v.overall === 'complete').length },
    });
  }
  return { products, today: todayUtc() };
}

/** A version answer without a record: is this version shipped, and which line is it on? */
export function lineOfSafe(v) {
  try {
    return lineOf(v);
  } catch {
    return null;
  }
}

export { cmpLine };
