// The vulnerability record view, shared by the work item panel and the global page's detail view.
import React, { useState } from 'react';
import {
  Button, ButtonGroup, Checkbox, Code, CodeBlock, Heading, Inline, Label, Modal, ModalBody, ModalFooter, ModalHeader, ModalTitle,
  ModalTransition, SectionMessage, Select, Stack, Strong, Text, TextArea, Textfield,
} from '@forge/react';
import { invoke, rovo } from '@forge/bridge';
import { AGENT, LineLozenge, table, perLineText } from './shared.jsx';

const OVERALL_MESSAGE = { gaps: 'error', scheduled: 'warning', complete: 'success' };
const TEMPLATE_LABEL = { 'lts-window': 'LTS window', 'latest-only': 'Latest only', 'last-n-minors': 'Last 3 minor lines' };

export function RecordForm({ issueKey, initial, severities, onSaved, onCancel }) {
  const [v, setV] = useState({ severity: initial?.severity ?? 'critical', introducedIn: initial?.introducedIn ?? '', advisoryId: initial?.advisoryId ?? '', cveId: initial?.cveId ?? '' });
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => {
    const value = e.target.value;
    setV((prev) => ({ ...prev, [k]: value }));
  };
  const options = severities.map((s) => ({ label: s, value: s }));
  const save = async () => {
    setBusy(true);
    const res = await invoke('setVuln', { issueKey, ...v });
    setBusy(false);
    if (!res.ok) {
      setStatus(res.error);
      return;
    }
    onSaved();
  };
  return (
    <Stack space="space.150">
      <Text>Patchline needs the severity and the version where the vulnerable code first shipped. It reads the fix versions from Jira.</Text>
      <Inline space="space.200" shouldWrap>
        <Stack space="space.050"><Label labelFor="severity">Severity</Label><Select inputId="severity" options={options} value={options.find((o) => o.value === v.severity)} onChange={(o) => setV((prev) => ({ ...prev, severity: o.value }))} /></Stack>
        <Stack space="space.050"><Label labelFor="introducedIn">Introduced in</Label><Textfield id="introducedIn" value={v.introducedIn} onChange={set('introducedIn')} placeholder="9.2.0" /></Stack>
        <Stack space="space.050"><Label labelFor="advisoryId">Advisory ID (optional)</Label><Textfield id="advisoryId" value={v.advisoryId} onChange={set('advisoryId')} placeholder="LSA-2026-07" /></Stack>
        <Stack space="space.050"><Label labelFor="cveId">CVE ID (optional)</Label><Textfield id="cveId" value={v.cveId} onChange={set('cveId')} /></Stack>
      </Inline>
      <ButtonGroup>
        <Button appearance="primary" onClick={save} isDisabled={busy || !v.introducedIn}>Save</Button>
        {onCancel ? <Button onClick={onCancel}>Cancel</Button> : null}
      </ButtonGroup>
      {status ? <SectionMessage appearance="error"><Text>{status}</Text></SectionMessage> : null}
    </Stack>
  );
}

function ExemptModal({ r, onClose, onDone }) {
  const candidates = r.lines.filter((l) => ['missing', 'recommended', 'no fix (not required)', 'scheduled'].includes(l.status)).map((l) => ({ label: `${l.line} (${l.status})`, value: l.line }));
  const [line, setLine] = useState(candidates[0]?.value ?? null);
  const [reason, setReason] = useState('');
  const [status, setStatus] = useState(null);
  const save = async () => {
    const res = await invoke('exempt', { issueKey: r.workItem, line, reason });
    if (!res.ok) {
      setStatus(res.error);
      return;
    }
    onDone();
    onClose();
  };
  return (
    <Modal onClose={onClose}>
      <ModalHeader><ModalTitle>Record an exemption</ModalTitle></ModalHeader>
      <ModalBody>
        <Stack space="space.150">
          <Text>The line is marked exempt with your reason, and Patchline comments on the work item as you.</Text>
          <Label labelFor="line">Line</Label>
          <Select inputId="line" options={candidates} value={candidates.find((o) => o.value === line) ?? null} onChange={(o) => setLine(o.value)} />
          <Label labelFor="reason">Reason (up to 300 characters)</Label>
          <TextArea id="reason" value={reason} onChange={(e) => { const value = e.target.value; setReason(value); }} />
          {status ? <SectionMessage appearance="error"><Text>{status}</Text></SectionMessage> : null}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>Cancel</Button>
        <Button appearance="primary" onClick={save} isDisabled={!line || !reason.trim()}>Record exemption</Button>
      </ModalFooter>
    </Modal>
  );
}

function VersionCheck({ issueKey }) {
  const [version, setVersion] = useState('');
  const [res, setRes] = useState(null);
  const check = async () => setRes(await invoke('checkVersion', { ref: issueKey, version }));
  return (
    <Stack space="space.100">
      <Heading as="h4">Is a version affected?</Heading>
      <Inline space="space.100" alignBlock="end">
        <Stack space="space.050"><Label labelFor="version">Version</Label><Textfield id="version" value={version} onChange={(e) => { const value = e.target.value; setVersion(value); }} placeholder="9.7.1" /></Stack>
        <Button onClick={check} isDisabled={!version.trim()}>Check</Button>
      </Inline>
      {res ? (res.ok
        ? <SectionMessage appearance={res.status === 'affected' ? 'warning' : res.status === 'not affected' ? 'success' : 'information'} title={`${res.version}: ${res.status}`}><Text>{res.reason}</Text></SectionMessage>
        : <SectionMessage appearance="error"><Text>{res.error}</Text></SectionMessage>) : null}
    </Stack>
  );
}

function ClaimsCheck({ issueKey, saved }) {
  const [v, setV] = useState({ affectedClaim: saved?.affectedClaim ?? '', fixedClaim: saved?.fixedClaim ?? '' });
  const [res, setRes] = useState(null);
  const set = (k) => (e) => {
    const value = e.target.value;
    setV((prev) => ({ ...prev, [k]: value }));
  };
  const check = async () => setRes(await invoke('checkClaims', { ref: issueKey, ...v }));
  return (
    <Stack space="space.100">
      <Heading as="h4">Check a draft advisory</Heading>
      <Text>Enter what the draft says. Patchline lists affected versions the draft misses first.</Text>
      <Inline space="space.200" shouldWrap>
        <Stack space="space.050"><Label labelFor="affectedClaim">Affected versions in the draft</Label><Textfield id="affectedClaim" value={v.affectedClaim} onChange={set('affectedClaim')} placeholder="10.0.0 - 10.0.1" /></Stack>
        <Stack space="space.050"><Label labelFor="fixedClaim">Fixed versions in the draft</Label><Textfield id="fixedClaim" value={v.fixedClaim} onChange={set('fixedClaim')} placeholder="10.0.2" /></Stack>
      </Inline>
      <Inline><Button onClick={check} isDisabled={!v.affectedClaim.trim()}>Check the draft</Button></Inline>
      {res ? (res.ok ? (
        <SectionMessage appearance={res.misses.length ? 'error' : res.falseAlarms.length || res.fixedNotListed.length ? 'warning' : 'success'} title={`The draft ${res.verdict}`}>
          <Stack space="space.050">
            <Text>{`Read as: ${res.parsedAffected}; fixed: ${res.parsedFixed.join(', ') || 'none'}. Computed: ${res.computed}.`}</Text>
            {res.misses.length ? <Text>{`Missed ${res.misses.length} affected shipped versions (${perLineText(res.missesPerLine)}).`}</Text> : null}
            {res.falseAlarms.length ? <Text>{`False alarms: ${res.falseAlarms.length} (${res.falseAlarms.slice(0, 6).join(', ')}${res.falseAlarms.length > 6 ? ', …' : ''}).`}</Text> : null}
            {res.fixedNotListed.length ? <Text>{`Fixed versions not listed: ${res.fixedNotListed.join(', ')}.`}</Text> : null}
            {res.listedNotFixed.length ? <Text>{`Listed as fixed but not a released fix version: ${res.listedNotFixed.join(', ')}.`}</Text> : null}
          </Stack>
        </SectionMessage>
      ) : <SectionMessage appearance="error"><Text>{res.error}</Text></SectionMessage>) : null}
    </Stack>
  );
}

export function Record({ data, reload, rovoEnabled }) {
  const r = data.record;
  const [modal, setModal] = useState(null);
  const [editing, setEditing] = useState(false);
  const [note, setNote] = useState(null);
  const [busy, setBusy] = useState(false);
  const [createVersions, setCreateVersions] = useState(false);
  const missing = r.lines.filter((l) => l.status === 'missing').map((l) => l.line);
  const run = async (name, payload, okText) => {
    setBusy(true);
    const res = await invoke(name, { issueKey: r.workItem, ...payload });
    setBusy(false);
    setNote(res.ok ? { ok: true, text: okText(res) } : { ok: false, text: res.error });
    await reload();
  };
  const ask = (prompt) => rovo.open({ ...AGENT, prompt });
  if (editing) return <RecordForm issueKey={r.workItem} initial={r} severities={data.severities} onSaved={async () => { setEditing(false); await reload(); }} onCancel={() => setEditing(false)} />;
  const rg = r.ranges;
  return (
    <Stack space="space.200">
      {data.isBackport ? <SectionMessage appearance="information"><Text>{`This work item is a backport of ${r.workItem}. Coverage for ${r.workItem}:`}</Text></SectionMessage> : null}
      <SectionMessage appearance={OVERALL_MESSAGE[r.overall] ?? 'information'} title={r.overall === 'gaps' ? `${r.missingLines.length} supported line${r.missingLines.length === 1 ? '' : 's'} still need${r.missingLines.length === 1 ? 's' : ''} a fix` : r.overall === 'scheduled' ? 'Fixes are scheduled on every required line' : 'Every required line has a released fix'}>
        <Text>{`${r.advisoryId ? `${r.advisoryId} · ` : ''}${r.severity}; the vulnerable code first shipped in ${r.introducedIn}. ${TEMPLATE_LABEL[r.template] ?? r.template} policy, policy date ${r.policyDate}${r.template === 'lts-window' ? `, feature window from ${r.windowStart}` : ''}.`}</Text>
      </SectionMessage>
      {(rg.stale?.stale) ? (
        <SectionMessage appearance="warning" title="The published record is out of date">
          <Text>{`Published ${r.published.on} as ${r.published.notation}. It now misclassifies ${rg.stale.versions.join(', ')}. Corrected: ${rg.interval}.`}</Text>
        </SectionMessage>
      ) : null}
      {r.warnings.filter((w) => !w.startsWith('published record')).map((w) => <SectionMessage key={w} appearance="warning"><Text>{w}</Text></SectionMessage>)}
      {table(['Line', 'Type', 'Policy', 'Status', 'Fix version', 'Reason'], r.lines.map((l) => [
        <Strong>{l.line}</Strong>, l.type === 'lts' ? 'LTS' : 'feature', l.need, <LineLozenge status={l.status} />, l.fixVersion ?? '—', l.exemptReason ? `${l.reason}. Exempt: ${l.exemptReason}` : l.reason,
      ]), [8, 9, 12, 19, 11, 41])}
      <ButtonGroup>
        {missing.length ? <Button appearance="primary" onClick={() => run('backports', { lines: missing.join(','), createMissingVersions: createVersions }, (res) => `Created ${res.created.map((c) => `${c.workItem} (${c.line}${c.fixVersion ? ` → ${c.fixVersion}` : ''})`).join(', ') || 'nothing'}${res.notes?.length ? `. ${res.notes.join('; ')}` : ''}.`)} isDisabled={busy}>{`Create backports for ${missing.join(', ')}`}</Button> : null}
        <Button onClick={() => setModal('exempt')} isDisabled={busy}>Record exemption</Button>
        <Button onClick={() => run('publish', {}, (res) => `Stored the published record: ${res.published.notation} (${res.published.on}).`)} isDisabled={busy}>Mark as published</Button>
        <Button onClick={() => setEditing(true)}>Edit record</Button>
        {rovoEnabled ? <Button onClick={() => ask(`Which supported lines still need a fix for ${r.workItem}?`)}>Ask Patchline</Button> : null}
      </ButtonGroup>
      {missing.length ? <Checkbox label="Create the next patch version on a line that has no planned version" isChecked={createVersions} onChange={() => setCreateVersions((x) => !x)} /> : null}
      {note ? <SectionMessage appearance={note.ok ? 'success' : 'error'}><Text>{note.text}</Text></SectionMessage> : null}
      <Stack space="space.100">
        <Heading as="h4">Affected versions</Heading>
        <Text>{`${rg.affectedCount} affected shipped versions (${perLineText(rg.affectedPerLine)}): `}<Code>{rg.interval}</Code></Text>
        <Text>{`Self-check with the CVE schema's algorithm: ${rg.selfCheck}. Jira's Affects versions field lists ${r.affectsField.listed} of ${r.affectsField.total}.`}</Text>
        <CodeBlock language="json" text={JSON.stringify(rg.cveVersions, null, 2)} />
      </Stack>
      <VersionCheck issueKey={r.workItem} />
      <ClaimsCheck issueKey={r.workItem} saved={r.claims} />
      {r.backportKeys.length ? <Text>{`Backports created by Patchline: ${r.backportKeys.join(', ')}.`}</Text> : null}
      <ModalTransition>{modal === 'exempt' ? <ExemptModal r={r} onClose={() => setModal(null)} onDone={reload} /> : null}</ModalTransition>
    </Stack>
  );
}
