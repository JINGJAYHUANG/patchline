// Resolver functions for the Patchline page, the work item panel and the glance, plus the triggers.
// People act as themselves; issue-property writes and triggers run as the app.

import Resolver from '@forge/resolver';
import { getItem, listProjects } from '../platform/jira.js';
import { getVuln, vulnForBackport, listProductKeys } from '../store/kv.js';
import {
  resolveRef, evaluate, panelView, versionAnswer, checkAdvisory, setVulnerability, recordExemption, markPublished,
  createBackports, portfolio, productView, saveProductSettings, recomputeProject, todayUtc,
} from '../services/patchline.js';
import { sampleStep, sampleRemove, sampleStatus, SAMPLE_STEPS } from '../services/sample.js';
import { SEVERITIES, TEMPLATES } from '../engine/policy.js';

const resolver = new Resolver();
const issueOf = (context) => context?.extension?.issue?.key ?? null;
const safe = (fn) => async (req) => {
  try {
    return await fn(req);
  } catch (error) {
    console.log(`resolver failed: ${error?.message}`);
    return { ok: false, error: error?.message ?? 'Something went wrong.' };
  }
};

resolver.define('portfolio', safe(async () => {
  const p = await portfolio();
  const samples = {};
  for (const prod of p.products) samples[prod.projectKey] = await sampleStatus(prod.projectKey);
  return { ok: true, ...p, samples, steps: SAMPLE_STEPS, severities: SEVERITIES, templates: TEMPLATES };
}));

resolver.define('projects', safe(async () => ({ ok: true, projects: await listProjects() })));

resolver.define('product', safe(async ({ payload }) => {
  const pv = await productView(String(payload?.projectKey ?? '').toUpperCase());
  if (!pv.ok) return pv;
  return { ok: true, settings: pv.settings, lines: pv.product.lines, ignored: pv.product.ignored, shipped: pv.product.universe.length, planned: Object.keys(pv.product.planned).length };
}));

resolver.define('saveProduct', safe(async ({ payload }) => saveProductSettings(payload ?? {})));

resolver.define('vuln', safe(async ({ payload, context }) => {
  const key = payload?.issueKey || issueOf(context);
  const vuln = await resolveRef(key);
  if (!vuln) {
    let summary = null;
    if (key) {
      const got = await getItem(key);
      summary = got.ok ? got.item.summary : null;
    }
    return { ok: true, record: null, issueKey: key, summary, severities: SEVERITIES };
  }
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev.status === 403 || ev.status === 404 ? { ok: false, error: 'No Patchline record found, or you cannot view it.' } : ev;
  return { ok: true, record: panelView(ev), issueKey: vuln.issueKey, isBackport: vuln.issueKey !== key, severities: SEVERITIES };
}));

resolver.define('setVuln', safe(async ({ payload, context }) => setVulnerability({ ...payload, issueKey: payload?.issueKey || issueOf(context) })));
resolver.define('exempt', safe(async ({ payload, context }) => recordExemption({ ...payload, issueKey: payload?.issueKey || issueOf(context) })));
resolver.define('publish', safe(async ({ payload, context }) => markPublished({ issueKey: payload?.issueKey || issueOf(context) })));
resolver.define('backports', safe(async ({ payload, context }) => createBackports({ ...payload, issueKey: payload?.issueKey || issueOf(context) })));

resolver.define('checkVersion', safe(async ({ payload, context }) => {
  const vuln = await resolveRef(payload?.ref || issueOf(context));
  if (!vuln) return { ok: false, error: 'No Patchline record on this work item.' };
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev.status === 403 || ev.status === 404 ? { ok: false, error: 'No Patchline record on this work item.' } : ev;
  const a = versionAnswer(ev, payload?.version);
  return a.ok === false ? a : { ok: true, ...a };
}));

resolver.define('checkClaims', safe(async ({ payload, context }) =>
  checkAdvisory({ ref: payload?.ref || issueOf(context), affectedClaim: payload?.affectedClaim, fixedClaim: payload?.fixedClaim, save: true })));

resolver.define('sampleStep', safe(async ({ payload }) => sampleStep({ projectKey: payload?.projectKey, index: Number(payload?.index ?? 0) })));
resolver.define('sampleRemove', safe(async ({ payload }) => sampleRemove(payload?.projectKey)));

export const handler = resolver.getDefinitions();

// ---------------- glance ----------------

const LOZENGE = {
  gaps: { label: 'Gaps', type: 'removed' },
  scheduled: { label: 'Scheduled', type: 'inprogress' },
  complete: { label: 'Complete', type: 'success' },
};

export async function glanceProperties(payload, context) {
  try {
    const key = context?.extension?.issue?.key ?? payload?.extension?.issue?.key;
    if (!key) return { label: 'Patchline' };
    const got = await getItem(key, { asApp: true });
    const p = got.ok ? got.item.prop : null;
    if (!p) return { label: 'Patchline' };
    const lz = p.stale === 'yes' ? { label: 'Stale record', type: 'moved' } : LOZENGE[p.coverage];
    if (!lz) return { label: 'Patchline' };
    const label = p.coverage === 'gaps' && p.stale !== 'yes' ? `${p.gaps} line${p.gaps === 1 ? '' : 's'} missing` : lz.label;
    return { label: 'Patchline', status: { type: 'lozenge', value: { label, type: lz.type } } };
  } catch (error) {
    console.log(`glance failed: ${error?.message}`);
    return { label: 'Patchline' };
  }
}

// ---------------- triggers ----------------

/** A version was created, updated, released, unreleased or deleted: recompute the products' records.
 *  There are few products per site, so every product is recomputed; a record only changes if its project's
 *  versions changed. Events caused by Patchline itself (the sample loader) are skipped. */
export async function onVersionEvent(event) {
  try {
    if (event?.selfGenerated) return;
    for (const k of await listProductKeys()) {
      const out = await recomputeProject(k, { asApp: true });
      console.log(`version-event ${event?.eventType ?? ''} ${event?.version?.name ?? ''} project=${k} ${JSON.stringify(out).slice(0, 300)}`);
    }
  } catch (error) {
    console.log(`version-event failed: ${error?.message}`);
  }
}

/** A work item changed: if it is a vulnerability or a backport, recompute that record. */
export async function onIssueUpdated(event) {
  try {
    const key = event?.issue?.key;
    if (!key) return;
    const parent = (await getVuln(key)) ? key : await vulnForBackport(key);
    if (!parent) return;
    const relevant = (event?.changelog?.items ?? []).some((i) => ['Fix Version', 'fixVersions', 'Version', 'status', 'Link'].includes(i.field));
    if (!relevant) return;
    const vuln = await getVuln(parent);
    if (!vuln) return;
    const out = await recomputeProject(vuln.projectKey, { asApp: true });
    console.log(`issue-updated ${key} -> ${parent} ${JSON.stringify(out).slice(0, 200)}`);
  } catch (error) {
    console.log(`issue-updated failed: ${error?.message}`);
  }
}

export { todayUtc };
