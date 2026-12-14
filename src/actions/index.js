// Rovo actions. The five GET actions that read are also the MCP tools (rovo:mcp) that other agents, such as a
// customer's own Studio agent, can call. Every answer comes from the engine; agents explain and quote.
// Writes (records, exemptions, published blocks, backports) need a person: Rovo's review card or a panel button.
// Outputs are capped at 50 KB.

import { fitOutput } from '../shared/limits.js';
import {
  resolveRef, evaluate, coverageOutput, rangesOutput, versionAnswer, checkAdvisory, listGaps, setVulnerability,
  recordExemption, markPublished, createBackports,
} from '../services/patchline.js';
import { fetchPage, pageIdFrom, createPage } from '../platform/confluence.js';

/** The reference from the inputs, else the Jira work item the agent was opened on. */
function refFrom(payload, field = 'ref') {
  const ctx = payload?.context ?? {};
  for (const v of [payload?.[field], ctx.jira?.issueKey, ctx.jira?.issue?.key, ctx.issueKey]) {
    const s = String(v ?? '').trim();
    if (s) return s;
  }
  return null;
}

async function guarded(name, payload, run, listKey = 'items') {
  const started = Date.now();
  try {
    const result = await run();
    const ctxKeys = Object.keys(payload?.context ?? {}).join(',') || 'none';
    console.log(`tool=${name} ref=${result?.workItem ?? '-'} ok=${result?.ok !== false} ms=${Date.now() - started} context=${ctxKeys}${result?.error ? ` error=${String(result.error).slice(0, 160)}` : ''}`);
    if (result?.ok === false) return result;
    return fitOutput({ ok: true, ...result }, { listKey });
  } catch (error) {
    console.log(`tool=${name} failed: ${error?.message}`);
    return { ok: false, error: `${name} failed: ${error?.message ?? 'unknown error'}` };
  }
}

const notFound = (ref) => ({
  ok: false,
  error: ref ? `No Patchline record for "${ref}". Give a work item key (LRK-1), an advisory ID or a CVE ID.` : 'Give a work item key, an advisory ID or a CVE ID, or open the vulnerability work item.',
});

async function evaluated(payload) {
  const ref = refFrom(payload);
  const vuln = await resolveRef(ref);
  if (!vuln) return { error: notFound(ref) };
  const ev = await evaluate(vuln);
  if (!ev.ok) return { error: ev.status === 403 || ev.status === 404 ? notFound(ref) : { ok: false, error: ev.error } };
  return { ev };
}

export const actionListGaps = (payload) => guarded('list-gaps', payload, async () =>
  listGaps({ projectKey: payload?.projectKey || undefined, severity: payload?.severity || undefined, includeScheduled: payload?.includeScheduled === true || payload?.includeScheduled === 'true' }));

export const actionGetCoverage = (payload) => guarded('get-coverage', payload, async () => {
  const { ev, error } = await evaluated(payload);
  return error ?? coverageOutput(ev);
}, 'lines');

export const actionCheckVersion = (payload) => guarded('check-version', payload, async () => {
  const { ev, error } = await evaluated(payload);
  if (error) return error;
  return versionAnswer(ev, payload?.version);
});

export const actionGetRanges = (payload) => guarded('get-affected-ranges', payload, async () => {
  const { ev, error } = await evaluated(payload);
  return error ?? rangesOutput(ev, payload?.format);
});

export const actionCheckAdvisory = (payload) => guarded('check-advisory', payload, async () =>
  checkAdvisory({ ref: refFrom(payload), affectedClaim: payload?.affectedClaim, fixedClaim: payload?.fixedClaim }), 'misses');

export const actionGetPageText = (payload) => guarded('get-page-text', payload, async () => {
  const id = pageIdFrom(payload?.page);
  if (!id) return { ok: false, error: 'Give a Confluence page link or page ID.' };
  const page = await fetchPage(id);
  if (!page.ok) return { ok: false, error: `Could not read page ${id} (HTTP ${page.status}). You may not have access to it.` };
  return { pageId: id, title: page.page.title, text: String(page.text ?? '').slice(0, 20000), url: page.page.url ?? null };
});

export const actionSetVulnerability = (payload) => guarded('set-vulnerability', payload, async () =>
  setVulnerability({ issueKey: refFrom(payload, 'issueKey'), severity: payload?.severity, introducedIn: payload?.introducedIn, advisoryId: payload?.advisoryId, cveId: payload?.cveId }));

export const actionRecordExemption = (payload) => guarded('record-exemption', payload, async () =>
  recordExemption({ issueKey: refFrom(payload, 'issueKey'), line: payload?.line, reason: payload?.reason }));

export const actionMarkPublished = (payload) => guarded('mark-published', payload, async () =>
  markPublished({ issueKey: refFrom(payload, 'issueKey') }));

export const actionCreateBackports = (payload) => guarded('create-backports', payload, async () =>
  createBackports({ issueKey: refFrom(payload, 'issueKey'), lines: payload?.lines, createMissingVersions: payload?.createMissingVersions === true || payload?.createMissingVersions === 'true' }), 'created');

export const actionWriteVersionTable = (payload) => guarded('write-version-table', payload, async () => {
  const ref = refFrom(payload, 'issueKey');
  const vuln = await resolveRef(ref);
  if (!vuln) return notFound(ref);
  const spaceKey = String(payload?.spaceKey ?? '').trim();
  if (!spaceKey) return { ok: false, error: 'Give the Confluence space key for the page.' };
  const ev = await evaluate(vuln);
  if (!ev.ok) return ev.status === 403 || ev.status === 404 ? notFound(ref) : { ok: false, error: ev.error };
  const name = vuln.advisoryId || vuln.cveId || vuln.issueKey;
  const blocks = [
    { p: `Computed by Patchline from the Jira versions of ${vuln.projectKey} on ${ev.product.evalDate}. Work item ${vuln.issueKey}: ${ev.item.summary}. Severity ${vuln.severity}; the vulnerable code first shipped in ${vuln.introducedIn}.` },
    { h2: 'Affected versions' },
    { p: `${ev.affected.length} affected shipped versions: ${ev.notation}.` },
    { h2: 'Release-line coverage' },
    { table: [['Line', 'Type', 'Policy', 'Status', 'Fix version', 'Reason'], ...ev.coverage.rows.map((r) => [r.line, r.type, r.need, r.status, r.fix ?? '—', r.why])] },
    { h2: 'CVE JSON 5 versions' },
    { code: JSON.stringify(ev.block, null, 2) },
  ];
  const page = await createPage({ spaceKey, title: `Version table: ${name} ${ev.item.summary}`.slice(0, 250), blocks });
  if (!page.ok) return { ok: false, error: page.error };
  return { workItem: vuln.issueKey, pageUrl: page.url, pageId: page.pageId };
});
