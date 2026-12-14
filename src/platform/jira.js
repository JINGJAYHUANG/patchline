// Jira REST calls. UI and agent calls run as the current user (people act under their own permissions);
// issue-property writes and the triggers run as the app. Patchline calls only Atlassian APIs.

import api, { route } from '@forge/api';

export const PROP_KEY = 'patchline';
const requester = (asApp) => (asApp ? api.asApp() : api.asUser());
const JSON_HEADERS = { Accept: 'application/json', 'Content-Type': 'application/json' };

async function parse(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text.slice(0, 300) };
  }
}

const errorText = (body, status) => (body.errorMessages ?? []).concat(Object.values(body.errors ?? {})).join(' ') || `HTTP ${status}`;
const FIELDS = ['summary', 'status', 'project', 'issuetype', 'fixVersions', 'versions', 'issuelinks', 'labels', 'description'];

export function itemOut(issue) {
  const f = issue.fields ?? {};
  return {
    key: issue.key,
    id: String(issue.id),
    summary: f.summary ?? issue.key,
    status: f.status?.name ?? '',
    done: f.status?.statusCategory?.key === 'done',
    projectKey: f.project?.key ?? null,
    projectId: f.project?.id ? String(f.project.id) : null,
    issueType: f.issuetype?.name ?? '',
    fixVersions: (f.fixVersions ?? []).map((v) => v.name),
    affectsVersions: (f.versions ?? []).map((v) => v.name),
    links: (f.issuelinks ?? []).map((l) => (l.outwardIssue ?? l.inwardIssue)?.key).filter(Boolean),
    labels: f.labels ?? [],
    description: f.description ?? null,
    prop: issue.properties?.[PROP_KEY] ?? null,
  };
}

export async function getItem(key, { asApp = false } = {}) {
  try {
    const res = await requester(asApp).requestJira(route`/rest/api/3/issue/${String(key)}?fields=${FIELDS.join(',')}&properties=${PROP_KEY}`);
    if (!res.ok) return { ok: false, status: res.status };
    return { ok: true, item: itemOut(await res.json()) };
  } catch (error) {
    console.log(`getItem ${key} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0, error: error?.message ?? 'Jira request failed.' };
  }
}

export async function searchItems(jql, { asApp = false, max = 100 } = {}) {
  const out = [];
  let nextPageToken;
  try {
    do {
      const res = await requester(asApp).requestJira(route`/rest/api/3/search/jql`, {
        method: 'POST',
        headers: JSON_HEADERS,
        body: JSON.stringify({ jql, fields: FIELDS, properties: [PROP_KEY], maxResults: Math.min(100, max - out.length), ...(nextPageToken ? { nextPageToken } : {}) }),
      });
      if (!res.ok) {
        const body = await parse(res);
        console.log(`jira search failed ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
        return { ok: false, status: res.status, items: out, error: errorText(body, res.status) };
      }
      const data = await res.json();
      for (const issue of data.issues ?? []) out.push(itemOut(issue));
      nextPageToken = data.nextPageToken;
    } while (nextPageToken && out.length < max);
    return { ok: true, items: out };
  } catch (error) {
    console.log(`jira search failed: ${error?.message ?? error}`);
    return { ok: false, status: 0, items: out, error: error?.message ?? 'Jira search failed.' };
  }
}

/** All versions of a project: [{ id, name, released, releaseDate, archived }]. */
export async function listVersions(projectKey, { asApp = false } = {}) {
  try {
    const res = await requester(asApp).requestJira(route`/rest/api/3/project/${String(projectKey)}/versions`);
    if (!res.ok) {
      const body = await parse(res);
      console.log(`listVersions ${projectKey} failed ${res.status}`);
      return { ok: false, status: res.status, error: errorText(body, res.status), versions: [] };
    }
    const data = await res.json();
    return {
      ok: true,
      versions: (data ?? []).map((v) => ({ id: String(v.id), name: v.name, released: Boolean(v.released), releaseDate: v.releaseDate ?? null, archived: Boolean(v.archived) })),
    };
  } catch (error) {
    console.log(`listVersions ${projectKey} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0, error: error?.message ?? 'Jira request failed.', versions: [] };
  }
}

/** Creates a version as the user (needs Administer Projects). */
export async function createVersion({ projectId, name, released, releaseDate, description }) {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/version`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ projectId: Number(projectId), name, released: Boolean(released), ...(releaseDate ? { releaseDate } : {}), ...(description ? { description } : {}) }),
    });
    if (!res.ok) {
      const body = await parse(res);
      return { ok: false, status: res.status, error: errorText(body, res.status) };
    }
    const v = await res.json();
    return { ok: true, id: String(v.id), name: v.name };
  } catch (error) {
    console.log(`createVersion ${name} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0, error: error?.message ?? 'Jira request failed.' };
  }
}

// Deletes run as the app: Forge refuses DELETE as the user here ("Authentication Required"), and the app's
// project role can delete the sample versions and work items it created.
export async function deleteVersion(id) {
  try {
    const res = await api.asApp().requestJira(route`/rest/api/3/version/${String(id)}`, { method: 'DELETE' });
    if (!res.ok && res.status !== 404) console.log(`deleteVersion ${id} failed ${res.status}: ${(await res.text()).slice(0, 200)}`);
    return { ok: res.ok || res.status === 404, status: res.status };
  } catch (error) {
    console.log(`deleteVersion ${id} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0 };
  }
}

export async function getProject(projectKey) {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/project/${String(projectKey)}`);
    if (!res.ok) return { ok: false, status: res.status };
    const p = await res.json();
    return { ok: true, id: String(p.id), key: p.key, name: p.name, style: p.style ?? null };
  } catch (error) {
    console.log(`getProject ${projectKey} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0 };
  }
}

export async function listProjects() {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/project/search?maxResults=100&orderBy=name`);
    if (!res.ok) {
      console.log(`listProjects failed ${res.status}: ${(await res.text()).slice(0, 200)}`);
      return [];
    }
    const data = await res.json();
    return (data.values ?? []).map((p) => ({ key: p.key, name: p.name, id: String(p.id) }));
  } catch (error) {
    console.log(`listProjects failed: ${error?.message ?? error}`);
    return [];
  }
}

/** Whether the current user holds a Jira permission on a project (for example ADMINISTER_PROJECTS). */
export async function hasProjectPermission(projectKey, permission) {
  const key = String(projectKey ?? '').trim();
  if (!key) return false;
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/mypermissions?projectKey=${key}&permissions=${permission}`);
    if (!res.ok) return false;
    const body = await res.json();
    return Boolean(body.permissions?.[permission]?.havePermission);
  } catch (error) {
    console.log(`permission check ${permission} for project ${key} failed: ${error?.message ?? error}`);
    return false;
  }
}

/** Whether the current user holds a Jira permission on one work item (for example EDIT_ISSUES). */
export async function hasIssuePermission(issueKey, permission) {
  const key = String(issueKey ?? '').trim();
  if (!key) return false;
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/mypermissions?issueKey=${key}&permissions=${permission}`);
    if (!res.ok) return false;
    const body = await res.json();
    return Boolean(body.permissions?.[permission]?.havePermission);
  } catch (error) {
    console.log(`permission check ${permission} for issue ${key} failed: ${error?.message ?? error}`);
    return false;
  }
}

export async function setProperty(key, value) {
  try {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${String(key)}/properties/${PROP_KEY}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(value),
    });
    if (!res.ok) console.log(`setProperty ${key} failed ${res.status}`);
    return { ok: res.ok, status: res.status };
  } catch (error) {
    console.log(`setProperty ${key} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0 };
  }
}

/** Creates a work item as the user, with fix versions and affects versions by name. */
export async function createItem({ projectKey, summary, description, fixVersions = [], affectsVersions = [], labels = [], issueType = 'Bug' }) {
  try {
    const post = (type) => api.asUser().requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        fields: {
          project: { key: projectKey },
          issuetype: { name: type },
          summary: String(summary).slice(0, 250),
          ...(description ? { description: adfParagraphs(description) } : {}),
          ...(fixVersions.length ? { fixVersions: fixVersions.map((name) => ({ name })) } : {}),
          ...(affectsVersions.length ? { versions: affectsVersions.map((name) => ({ name })) } : {}),
          ...(labels.length ? { labels } : {}),
        },
      }),
    });
    let res = await post(issueType);
    if (!res.ok && res.status === 400 && issueType !== 'Task') res = await post('Task');
    if (!res.ok) {
      const body = await parse(res);
      return { ok: false, status: res.status, error: errorText(body, res.status) };
    }
    const created = await res.json();
    return { ok: true, key: created.key, id: String(created.id) };
  } catch (error) {
    console.log(`createItem failed: ${error?.message ?? error}`);
    return { ok: false, status: 0, error: error?.message ?? 'Jira request failed.' };
  }
}

/** Links two work items ("relates to"), as the user. */
export async function linkItems(fromKey, toKey) {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/issueLink`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ type: { name: 'Relates' }, inwardIssue: { key: fromKey }, outwardIssue: { key: toKey } }),
    });
    return { ok: res.ok, status: res.status };
  } catch (error) {
    console.log(`linkItems ${fromKey}->${toKey} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0 };
  }
}

export async function addComment(key, text, { asApp = false } = {}) {
  try {
    const res = await requester(asApp).requestJira(route`/rest/api/3/issue/${String(key)}/comment`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ body: adfParagraphs(text) }),
    });
    return { ok: res.ok, status: res.status };
  } catch (error) {
    console.log(`addComment ${key} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0 };
  }
}

export async function deleteItem(key) {
  try {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${String(key)}?deleteSubtasks=true`, { method: 'DELETE' });
    if (!res.ok && res.status !== 404) console.log(`deleteItem ${key} failed ${res.status}: ${(await res.text()).slice(0, 200)}`);
    return { ok: res.ok || res.status === 404, status: res.status };
  } catch (error) {
    console.log(`deleteItem ${key} failed: ${error?.message ?? error}`);
    return { ok: false, status: 0 };
  }
}

export function adfParagraphs(text) {
  const lines = String(text ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
  return { type: 'doc', version: 1, content: lines.map((line) => ({ type: 'paragraph', content: [{ type: 'text', text: line }] })) };
}
