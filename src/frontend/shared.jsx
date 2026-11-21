import React from 'react';
import { DynamicTable, Lozenge } from '@forge/react';

export const AGENT = { type: 'forge', agentKey: 'patchline-agent', agentName: 'Patchline' };

const LINE_APPEARANCE = {
  fixed: 'success',
  scheduled: 'inprogress',
  missing: 'removed',
  recommended: 'new',
  exempt: 'moved',
  'no fix (not required)': 'default',
  'not affected': 'default',
  'not released': 'default',
};
const OVERALL = { gaps: ['Gaps', 'removed'], scheduled: ['Scheduled', 'inprogress'], complete: ['Complete', 'success'] };
const SEVERITY = { critical: 'removed', high: 'moved', medium: 'inprogress', low: 'default' };

export const LineLozenge = ({ status }) => <Lozenge appearance={LINE_APPEARANCE[status] ?? 'default'}>{status}</Lozenge>;
export const OverallLozenge = ({ overall }) => {
  const [label, appearance] = OVERALL[overall] ?? [overall ?? '—', 'default'];
  return <Lozenge appearance={appearance}>{label}</Lozenge>;
};
export const SeverityLozenge = ({ severity }) => <Lozenge appearance={SEVERITY[severity] ?? 'default'}>{severity ?? '—'}</Lozenge>;

/** A simple table from header cells and rows of cells; widths (optional) are column widths in percent. */
export const table = (cells, rows, widths) => (
  <DynamicTable
    head={{ cells: cells.map((c, i) => ({ key: `h${i}`, content: c, ...(widths?.[i] ? { width: widths[i] } : {}) })) }}
    rows={rows.map((r, i) => ({ key: `r${i}`, cells: r.map((c, j) => ({ key: `c${i}-${j}`, content: c })) }))}
  />
);

export const perLineText = (perLine) => Object.entries(perLine ?? {}).filter(([, n]) => n > 0).map(([l, n]) => `${l}: ${n}`).join(', ') || 'none';
