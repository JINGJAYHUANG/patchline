// R2, R3: groups a project's Jira versions into release lines and splits them into shipped and planned.
import { tryParse, lineOf, cmp, cmpLine } from './version.js';

/**
 * versions: [{ name, released, releaseDate }] as Jira returns them (releaseDate 'YYYY-MM-DD' or null).
 * lineSettings: [{ line, type: 'lts' | 'feature', endOfSupport }] set by a person in Settings.
 * evalDate: 'YYYY-MM-DD' (today). A version is shipped when Jira marks it as released.
 */
export function buildProduct(versions, lineSettings = [], evalDate) {
  const shipped = {};
  const planned = {};
  const ignored = [];
  for (const v of versions ?? []) {
    const name = String(v?.name ?? '').trim();
    if (!tryParse(name)) {
      if (name) ignored.push(name);
      continue;
    }
    const date = v.releaseDate ? String(v.releaseDate).slice(0, 10) : null;
    // A version Jira marks as released is shipped, even if its release date is later than today: the Releases
    // page can keep the planned date when a version is released early.
    if (v.released) shipped[name] = date;
    else planned[name] = date;
  }
  const settings = Object.fromEntries((lineSettings ?? []).map((s) => [String(s.line), s]));
  const names = [...new Set([...Object.keys(shipped), ...Object.keys(planned)].map(lineOf))].sort(cmpLine);
  const lines = names.map((line) => {
    const inLine = Object.keys(shipped).filter((v) => lineOf(v) === line).sort(cmp);
    const zero = `${line}.0`;
    const dated = inLine.filter((v) => shipped[v]);
    const firstRelease = shipped[zero] ?? (dated.length ? dated.map((v) => shipped[v]).sort()[0] : null);
    const s = settings[line] ?? {};
    return {
      line,
      type: s.type === 'lts' ? 'lts' : 'feature',
      endOfSupport: s.type === 'lts' ? s.endOfSupport ?? null : null,
      firstRelease,
      released: inLine.length > 0,
      shippedCount: inLine.length,
      plannedCount: Object.keys(planned).filter((v) => lineOf(v) === line).length,
    };
  });
  return { evalDate, shipped, planned, ignored, lines, universe: Object.keys(shipped).sort(cmp) };
}
