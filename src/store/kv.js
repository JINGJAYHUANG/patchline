// App storage (Forge KVS). No account IDs, names or email addresses are stored.
//   product:<PROJECT>   release-line settings for one Jira project (one project = one product)
//   products            the list of project keys with settings
//   vuln:<KEY-n>        a vulnerability record on a work item (severity, introduced in, exemptions, backports,
//                       published block, last claims check, cached coverage)
//   vulns:<PROJECT>     the list of work-item keys with records in a project
//   backport:<KEY-n>    the vulnerability a backport work item belongs to
//   sample:<PROJECT>    what "Load sample data" created, for "Remove sample data"
//   notified:<KEY-n>    stale-record events already commented on
//   lock:<KEY-n>:<id>   short-lived lock so that concurrent triggers comment once

import { kvs } from '@forge/kvs';

export const getProduct = async (projectKey) => (projectKey ? (await kvs.get(`product:${projectKey}`)) ?? null : null);
export const listProductKeys = async () => (await kvs.get('products')) ?? [];

export async function saveProduct(product) {
  await kvs.set(`product:${product.projectKey}`, { ...product, updatedAt: new Date().toISOString() });
  const keys = await listProductKeys();
  if (!keys.includes(product.projectKey)) await kvs.set('products', [...keys, product.projectKey]);
}

export async function deleteProduct(projectKey) {
  await kvs.delete(`product:${projectKey}`);
  await kvs.set('products', (await listProductKeys()).filter((k) => k !== projectKey));
}

export const getVuln = async (issueKey) => (issueKey ? (await kvs.get(`vuln:${issueKey}`)) ?? null : null);
export const listVulnKeys = async (projectKey) => (await kvs.get(`vulns:${projectKey}`)) ?? [];

export async function saveVuln(vuln) {
  await kvs.set(`vuln:${vuln.issueKey}`, { ...vuln, updatedAt: new Date().toISOString() });
  const keys = await listVulnKeys(vuln.projectKey);
  if (!keys.includes(vuln.issueKey)) await kvs.set(`vulns:${vuln.projectKey}`, [...keys, vuln.issueKey]);
  for (const b of vuln.backportKeys ?? []) await kvs.set(`backport:${b}`, vuln.issueKey);
}

export async function deleteVuln(vuln) {
  for (const b of vuln.backportKeys ?? []) await kvs.delete(`backport:${b}`);
  await kvs.delete(`vuln:${vuln.issueKey}`);
  await kvs.delete(`notified:${vuln.issueKey}`);
  await kvs.set(`vulns:${vuln.projectKey}`, (await listVulnKeys(vuln.projectKey)).filter((k) => k !== vuln.issueKey));
}

export async function listVulns(projectKey) {
  const out = [];
  for (const key of await listVulnKeys(projectKey)) {
    const v = await getVuln(key);
    if (v) out.push(v);
  }
  return out;
}

export const vulnForBackport = async (issueKey) => (issueKey ? (await kvs.get(`backport:${issueKey}`)) ?? null : null);

export const getSample = async (projectKey) => (await kvs.get(`sample:${projectKey}`)) ?? null;
export const setSample = (projectKey, value) => (value ? kvs.set(`sample:${projectKey}`, value) : kvs.delete(`sample:${projectKey}`));

export const getNotified = async (issueKey) => (await kvs.get(`notified:${issueKey}`)) ?? [];
export const setNotified = (issueKey, list) => kvs.set(`notified:${issueKey}`, list);

export const setLock = (key, token) => kvs.set(`lock:${key}`, token);
export const getLock = async (key) => (await kvs.get(`lock:${key}`)) ?? null;
