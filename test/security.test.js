import test from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';

const state = {
  kv: new Map(),
  resolvers: new Map(),
  adminProjects: new Set(),
  editableIssues: new Set(),
  visibleProjects: new Set(['LRK']),
  visibleIssues: new Set(),
  versionsByProject: new Map(),
  items: new Map(),
  deleteFailIssues: new Set(),
  jiraCalls: [],
  confluenceThrows: false,
};
globalThis.__patchlineMock = state;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@forge/api' || specifier === '@forge/kvs' || specifier === '@forge/resolver') {
      return { url: `mock://${specifier}`, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === 'mock://@forge/resolver') {
      return {
        format: 'module',
        shortCircuit: true,
        source: `
          export default class Resolver {
            define(name, fn) { globalThis.__patchlineMock.resolvers.set(name, fn); }
            getDefinitions() { return globalThis.__patchlineMock.resolvers; }
          }
        `,
      };
    }
    if (url === 'mock://@forge/kvs') {
      return {
        format: 'module',
        shortCircuit: true,
        source: `
          export const kvs = {
            get: async (k) => globalThis.__patchlineMock.kv.get(k),
            set: async (k, v) => { globalThis.__patchlineMock.kv.set(k, v); },
            delete: async (k) => { globalThis.__patchlineMock.kv.delete(k); },
          };
        `,
      };
    }
    if (url === 'mock://@forge/api') {
      return {
        format: 'module',
        shortCircuit: true,
        source: `
          export function route(strings, ...values) {
            return strings.reduce((acc, s, i) => acc + s + (i < values.length ? String(values[i]) : ''), '');
          }
          function jsonRes(ok, status, data) {
            return { ok, status, json: async () => data, text: async () => JSON.stringify(data) };
          }
          async function handleJira(actor, path, opts = {}) {
            const s = globalThis.__patchlineMock;
            s.jiraCalls.push({ actor, path, method: opts.method ?? 'GET', body: opts.body });
            if (path.startsWith('/rest/api/3/mypermissions')) {
              const u = new URL('https://example.test' + path);
              const perm = u.searchParams.get('permissions');
              const projectKey = u.searchParams.get('projectKey');
              const issueKey = u.searchParams.get('issueKey');
              const have = perm === 'ADMINISTER_PROJECTS'
                ? s.adminProjects.has(projectKey)
                : perm === 'EDIT_ISSUES'
                  ? s.editableIssues.has(issueKey)
                  : false;
              return jsonRes(true, 200, { permissions: { [perm]: { havePermission: have } } });
            }
            if (path.startsWith('/rest/api/3/project/') && path.endsWith('/versions')) {
              const pk = path.slice('/rest/api/3/project/'.length, -'/versions'.length);
              if (actor === 'user' && !s.visibleProjects.has(pk)) return jsonRes(false, 404, { errorMessages: ['No project'] });
              return jsonRes(true, 200, s.versionsByProject.get(pk) ?? []);
            }
            if (path.startsWith('/rest/api/3/project/') && !path.includes('search')) {
              const pk = path.slice('/rest/api/3/project/'.length);
              if (actor === 'user' && !s.visibleProjects.has(pk)) return jsonRes(false, 404, {});
              return jsonRes(true, 200, { id: '100', key: pk, name: pk });
            }
            if (path.startsWith('/rest/api/3/issue/') && path.includes('/properties/')) {
              return jsonRes(true, 200, {});
            }
            if (path.startsWith('/rest/api/3/issue/') && path.includes('/comment')) {
              return jsonRes(true, 201, { id: 'c1' });
            }
            if (path.startsWith('/rest/api/3/issue/') && opts.method === 'DELETE') {
              const key = path.slice('/rest/api/3/issue/'.length).split('?')[0];
              if (s.deleteFailIssues.has(key)) return jsonRes(false, 500, {});
              return jsonRes(true, 204, {});
            }
            if (path.startsWith('/rest/api/3/version/') && opts.method === 'DELETE') {
              return jsonRes(true, 204, {});
            }
            if (path.startsWith('/rest/api/3/issue/')) {
              const key = path.slice('/rest/api/3/issue/'.length).split('?')[0];
              if (actor === 'user' && !s.visibleIssues.has(key)) return jsonRes(false, 404, {});
              const item = s.items.get(key);
              return item ? jsonRes(true, 200, item) : jsonRes(false, 404, {});
            }
            if (path === '/rest/api/3/search/jql') {
              return jsonRes(true, 200, { issues: [] });
            }
            if (path === '/rest/api/3/issue' && opts.method === 'POST') {
              return jsonRes(true, 201, { key: 'LRK-99', id: '99' });
            }
            if (path === '/rest/api/3/issueLink' && opts.method === 'POST') {
              return jsonRes(true, 201, {});
            }
            return jsonRes(true, 200, {});
          }
          async function handleConfluence(path, opts = {}) {
            if (globalThis.__patchlineMock.confluenceThrows) {
              throw new Error('Confluence is not installed on this site');
            }
            return jsonRes(false, 404, {});
          }
          export default {
            asUser: () => ({
              requestJira: (p, o) => handleJira('user', p, o),
              requestConfluence: (p, o) => handleConfluence(p, o),
            }),
            asApp: () => ({
              requestJira: (p, o) => handleJira('app', p, o),
            }),
          };
        `,
      };
    }
    return nextLoad(url, context);
  },
});

const { onIssueUpdated } = await import('../src/resolvers/index.js');
const {
  actionGetCoverage, actionCheckVersion, actionGetRanges, actionCheckAdvisory, actionWriteVersionTable,
} = await import('../src/actions/index.js');
const {
  saveProductSettings, setVulnerability, recordExemption, markPublished, createBackports, checkAdvisory, portfolio, listGaps,
} = await import('../src/services/patchline.js');
const { sampleStep, sampleRemove } = await import('../src/services/sample.js');
const { createPage } = await import('../src/platform/confluence.js');

function makeIssue(key, projectKey, fixVersions = []) {
  return {
    key,
    id: key.replace(/\D/g, '') || '1',
    fields: {
      summary: `Vuln ${key}`,
      status: { name: 'Open', statusCategory: { key: 'indeterminate' } },
      project: { key: projectKey, id: '100' },
      issuetype: { name: 'Bug' },
      fixVersions: fixVersions.map((name) => ({ name })),
      versions: [],
      issuelinks: [],
      labels: ['security'],
      description: null,
    },
    properties: {},
  };
}

function reset({ admin = [], editable = [], visibleProjects = ['LRK'], visibleIssues = ['LRK-1'], deleteFailIssues = [], confluenceThrows = false } = {}) {
  state.kv.clear();
  state.jiraCalls.length = 0;
  state.adminProjects = new Set(admin);
  state.editableIssues = new Set(editable);
  state.visibleProjects = new Set(visibleProjects);
  state.visibleIssues = new Set(visibleIssues);
  state.deleteFailIssues = new Set(deleteFailIssues);
  state.confluenceThrows = confluenceThrows;
  state.versionsByProject = new Map([
    ['LRK', [
      { id: '1', name: '9.0.0', released: true, releaseDate: '2025-01-01', archived: false },
      { id: '2', name: '9.0.1', released: true, releaseDate: '2026-01-10', archived: false },
      { id: '3', name: '10.0.0', released: true, releaseDate: '2026-02-01', archived: false },
      { id: '4', name: '10.0.1', released: true, releaseDate: '2026-03-01', archived: false },
    ]],
    ['SEC', [
      { id: '10', name: '1.0.0', released: true, releaseDate: '2026-01-01', archived: false },
    ]],
  ]);
  state.items = new Map([
    ['LRK-1', makeIssue('LRK-1', 'LRK', ['10.0.1'])],
    ['SEC-1', makeIssue('SEC-1', 'SEC', [])],
  ]);
  state.kv.set('products', ['LRK', 'SEC']);
  state.kv.set('product:LRK', {
    projectKey: 'LRK',
    template: 'lts-window',
    params: { featureWindowMonths: 6, n: 3 },
    lines: [{ line: '9.0', type: 'lts', endOfSupport: '2028-01-01' }, { line: '10.0', type: 'feature', endOfSupport: null }],
  });
  state.kv.set('product:SEC', {
    projectKey: 'SEC',
    template: 'lts-window',
    params: { featureWindowMonths: 6, n: 3 },
    lines: [{ line: '1.0', type: 'lts', endOfSupport: '2028-01-01' }],
  });
  state.kv.set('vulns:LRK', ['LRK-1']);
  state.kv.set('vuln:LRK-1', {
    issueKey: 'LRK-1', issueId: '1', projectKey: 'LRK', severity: 'critical', introducedIn: '9.0.0',
    advisoryId: 'LSA-1', exemptions: [], backportKeys: [],
  });
  state.kv.set('vulns:SEC', ['SEC-1']);
  state.kv.set('vuln:SEC-1', {
    issueKey: 'SEC-1', issueId: '1', projectKey: 'SEC', severity: 'critical', introducedIn: '1.0.0',
    advisoryId: 'SECRET-ADV', exemptions: [], backportKeys: [],
  });
  state.kv.set('sample:LRK', { day: '2026-03-01', projectId: '100', versionIds: { '9.0.0': '1' }, items: { 1: 'LRK-1' }, complete: true });
  state.kv.set('sample:SEC', { day: '2026-03-01', projectId: '200', versionIds: { '1.0.0': '10' }, items: { 1: 'SEC-1' }, complete: true });
}

test('saveProductSettings, sampleStep, and sampleRemove require ADMINISTER_PROJECTS', async () => {
  reset({ admin: [] });

  const deniedSettings = await saveProductSettings({ projectKey: 'LRK', template: 'last-n-minors', n: 2 });
  assert.equal(deniedSettings.ok, false);
  assert.match(deniedSettings.error, /administer projects/i);
  assert.equal(state.kv.get('product:LRK').template, 'lts-window');

  const deniedLoad = await sampleStep({ projectKey: 'NEWP', index: 0 });
  assert.equal(deniedLoad.ok, false);
  assert.match(deniedLoad.error, /administer projects/i);
  assert.equal(state.kv.get('sample:NEWP'), undefined);

  // P1-2: index > 0 also enforces ADMINISTER_PROJECTS, complete guard, and bounds
  const deniedStep1 = await sampleStep({ projectKey: 'LRK', index: 1 });
  assert.equal(deniedStep1.ok, false);
  assert.match(deniedStep1.error, /administer projects/i);

  const deniedRemove = await sampleRemove('LRK');
  assert.equal(deniedRemove.ok, false);
  assert.match(deniedRemove.error, /administer projects/i);
  assert.equal(state.jiraCalls.some((c) => c.method === 'DELETE'), false, 'Non-admin must never trigger asApp deletes');
  assert.ok(state.kv.get('sample:LRK'), 'Sample record must remain intact');

  state.adminProjects.add('LRK');
  const completeStep1 = await sampleStep({ projectKey: 'LRK', index: 1 });
  assert.equal(completeStep1.ok, false);
  assert.match(completeStep1.error, /already loaded/i);
  assert.equal((await sampleStep({ projectKey: 'LRK', index: -1 })).ok, false);
  assert.equal((await sampleStep({ projectKey: 'LRK', index: 99 })).ok, false);

  const okSettings = await saveProductSettings({ projectKey: 'LRK', template: 'last-n-minors', n: 2 });
  assert.equal(okSettings.ok, true);
  assert.equal(state.kv.get('product:LRK').template, 'last-n-minors');

  // P2-2: failed Jira delete preserves KVS vuln, product, and sample record
  state.deleteFailIssues.add('LRK-1');
  const partialRemove = await sampleRemove('LRK');
  assert.equal(partialRemove.ok, false);
  assert.ok(state.kv.get('vuln:LRK-1'), 'Failed deleteItem must not wipe KVS vuln');
  assert.ok(state.kv.get('sample:LRK'), 'Failed deleteItem must preserve remaining sample record');

  state.deleteFailIssues.clear();
  const okRemove = await sampleRemove('LRK');
  assert.equal(okRemove.ok, true);
  assert.equal(state.kv.get('sample:LRK'), undefined);
});

test('vulnerability mutations enforce EDIT_ISSUES while read-only checkAdvisory still works without mutating KVS', async () => {
  reset({ editable: [] });

  const deniedSet = await setVulnerability({ issueKey: 'LRK-1', severity: 'low', introducedIn: '9.0.0' });
  assert.equal(deniedSet.ok, false);
  assert.match(deniedSet.error, /permission to edit/i);
  assert.equal(state.kv.get('vuln:LRK-1').severity, 'critical');

  const deniedExempt = await recordExemption({ issueKey: 'LRK-1', line: '9.0', reason: 'not exposed' });
  assert.equal(deniedExempt.ok, false);
  assert.match(deniedExempt.error, /permission to edit/i);
  assert.equal(state.kv.get('vuln:LRK-1').exemptions.length, 0);

  const deniedPub = await markPublished({ issueKey: 'LRK-1' });
  assert.equal(deniedPub.ok, false);
  assert.match(deniedPub.error, /permission to edit/i);
  assert.equal(state.kv.get('vuln:LRK-1').published, undefined);

  const deniedBp = await createBackports({ issueKey: 'LRK-1', lines: '9.0' });
  assert.equal(deniedBp.ok, false);
  assert.match(deniedBp.error, /permission to edit/i);

  // Read-only draft check works but does NOT mutate KVS even with save: true
  const roCheck = await checkAdvisory({ ref: 'LRK-1', affectedClaim: '10.0.0', fixedClaim: '10.0.1', save: true });
  assert.equal(roCheck.ok, true);
  assert.equal(roCheck.saved, false);
  assert.equal(state.kv.get('vuln:LRK-1').claims, undefined);
  assert.equal(state.jiraCalls.some((c) => c.path.includes('/properties/patchline')), false);

  // Authorized editor succeeds
  state.editableIssues.add('LRK-1');
  const okCheck = await checkAdvisory({ ref: 'LRK-1', affectedClaim: '10.0.0', fixedClaim: '10.0.1', save: true });
  assert.equal(okCheck.ok, true);
  assert.equal(okCheck.saved, true);
  assert.equal(state.kv.get('vuln:LRK-1').claims.affectedClaim, '10.0.0');

  const okExempt = await recordExemption({ issueKey: 'LRK-1', line: '9.0', reason: 'mitigated' });
  assert.equal(okExempt.ok, true);
  assert.equal(state.kv.get('vuln:LRK-1').exemptions.length, 1);

  const okPub = await markPublished({ issueKey: 'LRK-1' });
  assert.equal(okPub.ok, true);
  assert.ok(state.kv.get('vuln:LRK-1').published);
});

test('portfolio is strictly read-only (no writeCache poisoning) and omits restricted projects/issues; advisory probing never leaks SEC-1', async () => {
  reset({ visibleProjects: ['LRK'], visibleIssues: ['LRK-1'] });
  // Attach a restricted backport SEC-99 (which fixes 9.0.1) + cached complete state on LRK-1
  state.items.set('SEC-99', makeIssue('SEC-99', 'SEC', ['9.0.1']));
  const origCache = { overall: 'complete', gaps: [], on: '2026-03-01T00:00:00Z' };
  state.kv.set('vuln:LRK-1', { ...state.kv.get('vuln:LRK-1'), backportKeys: ['SEC-99'], cache: origCache });

  const gaps = await listGaps({});
  assert.deepEqual(gaps.items.map((x) => x.workItem), ['LRK-1']);

  const port = await portfolio();
  assert.deepEqual(port.products.map((p) => p.projectKey), ['LRK']);
  // P1-1: portfolio must make 0 property writes and never poison LRK-1 cache when backport SEC-99 is restricted
  assert.equal(state.jiraCalls.some((c) => c.path.includes('/properties/patchline')), false);
  assert.deepEqual(state.kv.get('vuln:LRK-1').cache, origCache);

  const resolverPortfolio = state.resolvers.get('portfolio');
  const res = await resolverPortfolio({});
  assert.equal(res.ok, true);
  assert.deepEqual(Object.keys(res.samples), ['LRK'], 'Must not leak restricted SEC sample record');
  assert.equal(res.samples.SEC, undefined);

  // P1-5: probing restricted advisory ID SECRET-ADV must never leak restricted Jira key SEC-1
  const probes = [
    await actionGetCoverage({ ref: 'SECRET-ADV' }),
    await actionCheckVersion({ ref: 'SECRET-ADV', version: '1.0.0' }),
    await actionGetRanges({ ref: 'SECRET-ADV' }),
    await actionCheckAdvisory({ ref: 'SECRET-ADV', affectedClaim: 'bad-syntax' }),
    await actionWriteVersionTable({ issueKey: 'SECRET-ADV', spaceKey: 'LRK' }),
    await recordExemption({ issueKey: 'SECRET-ADV', line: '1.0', reason: 'test' }),
    await markPublished({ issueKey: 'SECRET-ADV' }),
    await createBackports({ issueKey: 'SECRET-ADV', lines: '1.0' }),
    await state.resolvers.get('vuln')({ payload: { issueKey: 'SECRET-ADV' }, context: {} }),
    await state.resolvers.get('checkVersion')({ payload: { ref: 'SECRET-ADV', version: '1.0.0' }, context: {} }),
  ];
  for (const probe of probes) {
    assert.equal(probe.ok, false);
    assert.doesNotMatch(JSON.stringify(probe), /SEC-1/, 'Must never leak restricted Jira issue key SEC-1');
  }
});

test('Jira-only Confluence error and missing vuln in onIssueUpdated are handled cleanly', async () => {
  reset({ confluenceThrows: true });

  const pageRes = await createPage({ spaceKey: 'SEC', title: 'Advisory', blocks: [{ p: 'Hello' }] });
  assert.equal(pageRes.ok, false);
  assert.ok(pageRes.error);

  // Orphan backport pointing to deleted vuln must not throw
  state.kv.set('backport:LRK-404', 'LRK-MISSING');
  await assert.doesNotReject(async () => {
    await onIssueUpdated({ issue: { key: 'LRK-404' }, changelog: { items: [{ field: 'Fix Version' }] } });
  });
});
