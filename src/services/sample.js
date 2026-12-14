// "Load sample data" and "Remove sample data" for Larkspur Server (all fictional). Loading runs in short steps
// that the page calls one after another, because a single function call has a time limit: three steps create
// the 49 versions, five steps create one work item each, and the last step publishes LRK-3's record.
// Dates are relative to the load day, so the numbers match the testing guide on any day.

import { sampleVersions, sampleLines, SAMPLE_ITEMS, PRODUCT_NAME } from '../engine/demo.js';
import { todayIso } from '../engine/dates.js';
import { createVersion, deleteVersion, createItem, deleteItem, getProject, listVersions, searchItems, hasProjectPermission } from '../platform/jira.js';
import { getSample, setSample, saveProduct, getVuln, deleteVuln, getProduct, deleteProduct } from '../store/kv.js';
import { setVulnerability, markPublished, productSettings } from './patchline.js';

const VERSION_BATCHES = [[0, 17], [17, 33], [33, 49]];
export const SAMPLE_STEPS = VERSION_BATCHES.length + SAMPLE_ITEMS.length + 1;

const normKey = (k) => String(k ?? '').trim().toUpperCase();

export async function sampleStep({ projectKey, index }) {
  const key = normKey(projectKey);
  if (!/^[A-Z][A-Z0-9_]+$/.test(key)) return { ok: false, error: 'Choose a Jira project.' };
  if (!Number.isInteger(index) || index < 0 || index >= SAMPLE_STEPS) return { ok: false, error: 'Invalid sample step.' };
  if (!(await hasProjectPermission(key, 'ADMINISTER_PROJECTS'))) {
    return { ok: false, error: `You need Administer Projects permission on ${key} to load sample data.` };
  }
  let record = await getSample(key);
  if (record?.complete) return { ok: false, error: `Sample data is already loaded in ${key}. Remove it first.` };
  if (index === 0) {
    const project = await getProject(key);
    if (!project.ok) return { ok: false, error: `Could not read project ${key} (HTTP ${project.status}).` };
    const existing = await listVersions(key);
    const names = new Set((existing.versions ?? []).map((v) => v.name));
    const clash = sampleVersions(todayIso()).map((v) => v.name).filter((n) => names.has(n));
    if (clash.length) return { ok: false, error: `${key} already has versions ${clash.slice(0, 3).join(', ')}${clash.length > 3 ? '…' : ''}. Use a new project (see the testing guide).` };
    record = { day: todayIso(), projectId: project.id, versionIds: {}, items: {}, complete: false };
    await setSample(key, record);
    const settings = await productSettings(key);
    await saveProduct({ ...settings, projectKey: key, name: PRODUCT_NAME, lines: sampleLines(record.day), sample: true });
  }
  if (!record) return { ok: false, error: 'Start the load again from the first step.' };
  if (index < VERSION_BATCHES.length) {
    const [a, b] = VERSION_BATCHES[index];
    for (const v of sampleVersions(record.day).slice(a, b)) {
      if (record.versionIds[v.name]) continue;
      const made = await createVersion({ projectId: record.projectId, name: v.name, released: v.released, releaseDate: v.releaseDate, description: 'Sample version created by Patchline (fictional)' });
      if (!made.ok) return { ok: false, error: `Jira did not create version ${v.name}: ${made.error}. Patchline needs the Administer Projects permission on this project.` };
      record.versionIds[v.name] = made.id;
    }
    await setSample(key, record);
    return { ok: true, done: false, index, note: `${Object.keys(record.versionIds).length} versions created` };
  }
  const itemIndex = index - VERSION_BATCHES.length;
  if (itemIndex < SAMPLE_ITEMS.length) {
    const s = SAMPLE_ITEMS[itemIndex];
    const created = await createItem({
      projectKey: key,
      summary: s.summary,
      description: `${s.description}\nSample vulnerability created by Patchline (fictional data).`,
      fixVersions: s.fixVersions,
      affectsVersions: s.affectsVersions ?? [],
      labels: ['security'],
    });
    if (!created.ok) return { ok: false, error: `Jira did not create the work item: ${created.error}` };
    record.items[String(itemIndex + 1)] = created.key;
    await setSample(key, record);
    const set = await setVulnerability({ issueKey: created.key, severity: s.severity, introducedIn: s.introducedIn, advisoryId: s.advisoryId, sample: true });
    if (!set.ok) return { ok: false, error: set.error };
    return { ok: true, done: false, index, workItem: created.key };
  }
  // Last step: LRK-3's advisory was published before 9.6.4 ships, so its record is stored now.
  const lrk3 = record.items['3'];
  if (lrk3) {
    const pub = await markPublished({ issueKey: lrk3 });
    if (!pub.ok) return { ok: false, error: pub.error };
  }
  record.complete = true;
  await setSample(key, record);
  const keys = Object.values(record.items);
  return {
    ok: true,
    done: true,
    index,
    message: `Created ${Object.keys(record.versionIds).length} versions (46 released, 3 planned), ${keys.length} work items (${keys[0]} to ${keys[keys.length - 1]}) and 6 release lines.`,
  };
}

export async function sampleStatus(projectKey) {
  const record = await getSample(normKey(projectKey));
  return record ? { loaded: Boolean(record.complete), partial: !record.complete, items: record.items, day: record.day, versions: Object.keys(record.versionIds).length } : { loaded: false };
}

/**
 * Deletes the sample work items (and the backports Patchline created for them), the sample versions and the
 * records. Each call works for at most about 18 seconds and saves what is left; the page calls again until done.
 */
export async function sampleRemove(projectKey) {
  const key = normKey(projectKey);
  if (!/^[A-Z][A-Z0-9_]+$/.test(key)) return { ok: false, error: 'Choose a Jira project.' };
  if (!(await hasProjectPermission(key, 'ADMINISTER_PROJECTS'))) {
    return { ok: false, error: `You need Administer Projects permission on ${key} to remove sample data.` };
  }
  const record = await getSample(key);
  if (!record) return { ok: false, error: `No sample data is recorded for ${key}.` };
  const started = Date.now();
  if (!record.removal) {
    const items = [];
    for (const issueKey of Object.values(record.items)) {
      const vuln = await getVuln(issueKey);
      items.push(...(vuln?.backportKeys ?? []), issueKey);
    }
    const found = await searchItems(`project = "${key}" AND labels = backport AND text ~ "Created by Patchline"`, { asApp: true, max: 50 });
    for (const it of found.items ?? []) if (!items.includes(it.key)) items.push(it.key);
    record.removal = { items, versions: Object.entries(record.versionIds), deletedItems: 0, deletedVersions: 0, failed: [], failedItems: [], failedVersions: [] };
    await setSample(key, record);
  }
  const r = record.removal;
  r.failedItems ??= [];
  r.failedVersions ??= [];
  while (r.items.length && Date.now() - started < 18000) {
    const issueKey = r.items.shift();
    const res = await deleteItem(issueKey);
    if (res.ok) {
      r.deletedItems++;
      const vuln = await getVuln(issueKey);
      if (vuln) await deleteVuln(vuln);
    } else {
      r.failed.push(issueKey);
      r.failedItems.push(issueKey);
    }
  }
  while (!r.items.length && r.versions.length && Date.now() - started < 18000) {
    const [name, id] = r.versions.shift();
    const res = await deleteVersion(id);
    if (res.ok) {
      r.deletedVersions++;
    } else {
      r.failed.push(`version ${name}`);
      r.failedVersions.push([name, id]);
    }
  }
  if (r.items.length || r.versions.length) {
    await setSample(key, record);
    return { ok: true, done: false, message: `Removing… ${r.deletedItems} work items and ${r.deletedVersions} versions deleted so far.` };
  }
  if (r.failed.length === 0) {
    const product = await getProduct(key);
    if (product?.sample) await deleteProduct(key);
    await setSample(key, null);
  } else {
    const remainingItems = Object.fromEntries(r.failedItems.map((ik, i) => [String(i + 1), ik]));
    const remainingVersions = Object.fromEntries(r.failedVersions);
    await setSample(key, { ...record, items: remainingItems, versionIds: remainingVersions, complete: false, removal: null });
  }
  return {
    ok: r.failed.length === 0,
    done: true,
    message: r.failed.length
      ? `Removed ${r.deletedItems} work items and ${r.deletedVersions} versions; could not delete ${r.failed.slice(0, 5).join(', ')}.`
      : `Removed ${r.deletedItems} work items and ${r.deletedVersions} versions from ${key}.`,
  };
}
