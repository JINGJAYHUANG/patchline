import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box, Button, ButtonGroup, Checkbox, EmptyState, Heading, Inline, Label, Lozenge, SectionMessage, Select, Spinner, Stack, Strong,
  Tab, TabList, TabPanel, Tabs, Text, Textfield,
} from '@forge/react';
import { invoke, rovo } from '@forge/bridge';
import { OverallLozenge, SeverityLozenge, table } from './shared.jsx';
import { Record } from './record.jsx';

/** One vulnerability at full width: the same view as the work item's Release-line coverage panel. */
function VulnDetail({ issueKey, onBack, rovoEnabled }) {
  const [data, setData] = useState(null);
  const load = () => invoke('vuln', { issueKey }).then(setData).catch((e) => setData({ ok: false, error: String(e?.message ?? e) }));
  useEffect(() => {
    load();
  }, [issueKey]);
  let body;
  if (!data) body = <Spinner label={`Loading ${issueKey}`} />;
  else if (!data.ok) body = <SectionMessage appearance="warning" title="Patchline could not load"><Text>{data.error}</Text></SectionMessage>;
  else if (!data.record) body = <Text>{`No Patchline record on ${issueKey}.`}</Text>;
  else {
    body = (
      <Stack space="space.200">
        <Heading as="h3">{`${data.record.workItem}: ${data.record.summary}`}</Heading>
        <Record data={data} reload={load} rovoEnabled={rovoEnabled} />
      </Stack>
    );
  }
  return (
    <Stack space="space.200">
      <Inline space="space.100" alignBlock="center">
        <Button appearance="subtle" onClick={onBack}>← All vulnerabilities</Button>
        <Text>{`The same view is on ${issueKey}'s Release-line coverage panel.`}</Text>
      </Inline>
      {body}
    </Stack>
  );
}

function Vulnerabilities({ data, onChanged, rovoEnabled }) {
  const [open, setOpen] = useState(null);
  if (open) return <VulnDetail issueKey={open} rovoEnabled={rovoEnabled} onBack={() => { setOpen(null); onChanged(); }} />;
  if (!data.products.length) {
    return <EmptyState header="No products yet" description="Open a vulnerability work item and set its Patchline record, or load the sample data under Settings." />;
  }
  return (
    <Stack space="space.300">
      <Text>Click a work item to open its coverage, ranges, version check and draft check.</Text>
      {data.products.map((p) => (
        <Stack key={p.projectKey} space="space.100">
          <Heading as="h4">{`${p.projectKey}: ${p.shippedCount} shipped versions in ${p.lines.filter((l) => l.released).length} release lines`}</Heading>
          {p.error ? <SectionMessage appearance="warning"><Text>{p.error}</Text></SectionMessage> : null}
          <Inline space="space.100">
            <Lozenge appearance="removed">{`Gaps: ${p.counts.gaps}`}</Lozenge>
            <Lozenge appearance="inprogress">{`Scheduled: ${p.counts.scheduled}`}</Lozenge>
            <Lozenge appearance="success">{`Complete: ${p.counts.complete}`}</Lozenge>
          </Inline>
          {p.vulns.length ? table(['Work item', 'Advisory', 'Severity', 'Coverage', 'Missing lines', 'Affected', 'Ranges', 'Record'], p.vulns.map((v) => (v.error ? [v.workItem, '', '', '', '', '', v.error, ''] : [
            <Button appearance="subtle" onClick={() => setOpen(v.workItem)}>{v.workItem}</Button>, v.advisoryId ?? '—', <SeverityLozenge severity={v.severity} />, <OverallLozenge overall={v.overall} />,
            v.missingLines.join(', ') || (v.scheduledLines.length ? `scheduled: ${v.scheduledLines.join(', ')}` : '—'), String(v.affected), v.notation,
            v.stale.length ? <Lozenge appearance="moved">{`stale: ${v.stale.join(', ')}`}</Lozenge> : '—',
          ])), [10, 15, 10, 12, 13, 9, 21, 10]) : <Text>No vulnerability records in this project yet.</Text>}
          {p.ignored.length ? <Text>{`Ignored versions (not MAJOR.MINOR.PATCH): ${p.ignored.slice(0, 10).join(', ')}${p.ignored.length > 10 ? ', …' : ''}.`}</Text> : null}
        </Stack>
      ))}
    </Stack>
  );
}

function ReleaseLines({ data, onChanged }) {
  const products = data.products.map((p) => ({ label: p.projectKey, value: p.projectKey }));
  // The tab can mount before any product exists (sample data is loaded later from Settings), so the chosen
  // project falls back to the first product whenever the choice is missing from the current data.
  const [chosen, setProject] = useState(null);
  const project = products.some((o) => o.value === chosen) ? chosen : (products[0]?.value ?? null);
  const current = data.products.find((p) => p.projectKey === project);
  const [lines, setLines] = useState(null);
  const [template, setTemplate] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [status, setStatus] = useState(null);
  useEffect(() => {
    if (!current) {
      setLines(null);
      return;
    }
    setLines(current.lines.map((l) => ({ line: l.line, type: l.type, endOfSupport: l.endOfSupport ?? '', firstRelease: l.firstRelease, shippedCount: l.shippedCount, plannedCount: l.plannedCount })));
    setTemplate(current.settings.template);
  }, [project, data]);
  if (!products.length) return <Text>Patchline lists products here once a project has a vulnerability record or sample data.</Text>;
  if (!lines) return <Spinner label="Loading release lines" />;
  const typeOptions = [{ label: 'feature', value: 'feature' }, { label: 'LTS', value: 'lts' }];
  const templateOptions = [
    { label: 'LTS window (Atlassian-style policy, default)', value: 'lts-window' },
    { label: 'Latest only (CRA Art. 13(10) condition)', value: 'latest-only' },
    { label: 'Last 3 minor lines (Kubernetes-style)', value: 'last-n-minors' },
  ];
  const setLine = (i, k, value) => setLines((prev) => prev.map((l, j) => (j === i ? { ...l, [k]: value } : l)));
  const save = async () => {
    const res = await invoke('saveProduct', { projectKey: project, template, lines: lines.map(({ line, type, endOfSupport }) => ({ line, type, endOfSupport: endOfSupport || null })), confirmLatestOnly: confirm });
    setStatus(res.ok ? { ok: true, text: 'Saved. Coverage was recomputed for every record in the project.' } : { ok: false, text: res.error });
    if (res.ok) onChanged();
  };
  return (
    <Stack space="space.200">
      <Inline space="space.200" alignBlock="end">
        <Stack space="space.050"><Label labelFor="product">Product (Jira project)</Label><Select inputId="product" options={products} value={products.find((o) => o.value === project) ?? null} onChange={(o) => setProject(o.value)} /></Stack>
        <Stack space="space.050"><Label labelFor="template">Fix policy</Label><Select inputId="template" options={templateOptions} value={templateOptions.find((o) => o.value === template) ?? null} onChange={(o) => setTemplate(o.value)} /></Stack>
      </Inline>
      {template === 'latest-only' ? <Checkbox label="I confirm earlier users can get the latest version free of charge and without extra costs to adjust their environment (CRA Art. 13(10))" isChecked={confirm} onChange={() => setConfirm((x) => !x)} /> : null}
      {table(['Line', 'Type', 'End of support (LTS)', 'First release', 'Shipped', 'Planned'], lines.map((l, i) => [
        <Strong>{l.line}</Strong>,
        <Select inputId={`type-${l.line}`} options={typeOptions} value={typeOptions.find((o) => o.value === l.type)} onChange={(o) => setLine(i, 'type', o.value)} />,
        l.type === 'lts' ? <Textfield id={`eos-${l.line}`} value={l.endOfSupport} placeholder="YYYY-MM-DD" onChange={(e) => { const value = e.target.value; setLine(i, 'endOfSupport', value); }} /> : '—',
        l.firstRelease ?? 'not released', String(l.shippedCount), String(l.plannedCount),
      ]))}
      <Text>Lines and release dates come from the project's Jira versions (MAJOR.MINOR.PATCH). Releasing a version in Jira updates every record.</Text>
      <Button appearance="primary" onClick={save}>Save release lines</Button>
      {status ? <SectionMessage appearance={status.ok ? 'success' : 'error'}><Text>{status.text}</Text></SectionMessage> : null}
    </Stack>
  );
}

function Settings({ data, onChanged }) {
  const [projects, setProjects] = useState(null);
  const [project, setProject] = useState(null);
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  useEffect(() => {
    invoke('projects').then((d) => setProjects(d.projects ?? []));
  }, []);
  if (!projects) return <Spinner label="Loading projects" />;
  const options = projects.map((p) => ({ label: `${p.name} (${p.key})`, value: p.key }));
  const load = async () => {
    setBusy(true);
    setStatus({ ok: true, text: `Loading sample data (${data.steps} steps)…` });
    for (let i = 0; i < data.steps; i += 1) {
      const res = await invoke('sampleStep', { projectKey: project, index: i });
      if (!res.ok) {
        setStatus({ ok: false, text: res.error });
        setBusy(false);
        return;
      }
      setStatus({ ok: true, text: res.done ? res.message : `Step ${i + 1} of ${data.steps}: ${res.workItem ? `created ${res.workItem}` : res.note}…` });
    }
    setBusy(false);
    onChanged();
  };
  const remove = async () => {
    setBusy(true);
    let res = null;
    for (let i = 0; i < 20; i += 1) {
      res = await invoke('sampleRemove', { projectKey: project });
      setStatus({ ok: res.ok, text: res.message ?? res.error });
      if (!res.ok || res.done) break;
    }
    setBusy(false);
    setConfirm(false);
    onChanged();
  };
  return (
    <Stack space="space.200">
      <Heading as="h4">Sample data</Heading>
      <Text>Creates the fictional product Larkspur Server in a project you choose: 49 versions in 6 release lines (two LTS lines) and 5 vulnerabilities (LRK-1 to LRK-5) that show gaps, scheduled fixes and complete coverage. Dates are relative to today, so the numbers match the testing guide. Use a new company-managed software project named Larkspur Server with the key LRK.</Text>
      <Label labelFor="project">Project</Label>
      <Select inputId="project" options={options} value={options.find((o) => o.value === project) ?? null} onChange={(o) => setProject(o.value)} placeholder="Choose a project, e.g. Larkspur Server (LRK)" />
      <ButtonGroup>
        <Button appearance="primary" onClick={load} isDisabled={!project || busy}>Load sample data</Button>
        {confirm
          ? <Button appearance="danger" onClick={remove} isDisabled={busy}>Delete the sample versions and work items</Button>
          : <Button onClick={() => setConfirm(true)} isDisabled={!project || busy}>Remove sample data</Button>}
        {confirm ? <Button onClick={() => setConfirm(false)}>Cancel</Button> : null}
      </ButtonGroup>
      {status ? <SectionMessage appearance={status.ok ? 'information' : 'error'}><Text>{status.text}</Text></SectionMessage> : null}
    </Stack>
  );
}

function App() {
  const [data, setData] = useState(null);
  const [rovoEnabled, setRovoEnabled] = useState(false);
  const reload = () => invoke('portfolio').then(setData).catch((e) => setData({ ok: false, error: String(e?.message ?? e) }));
  useEffect(() => {
    reload();
    rovo.isEnabled().then(setRovoEnabled).catch(() => setRovoEnabled(false));
  }, []);
  if (!data) return <Spinner label="Loading Patchline" />;
  if (!data.ok) return <SectionMessage appearance="warning" title="Patchline could not load"><Text>{data.error}</Text></SectionMessage>;
  return (
    <Stack space="space.200">
      <Text>Patchline computes which shipped versions a vulnerability affects, which supported release lines still need the fix, and what each customer should upgrade to, from your Jira versions.</Text>
      <Tabs id="patchline-tabs">
        <TabList>
          <Tab>Vulnerabilities</Tab>
          <Tab>Release lines</Tab>
          <Tab>Settings</Tab>
        </TabList>
        <TabPanel><Box paddingBlock="space.200"><Vulnerabilities data={data} onChanged={reload} rovoEnabled={rovoEnabled} /></Box></TabPanel>
        <TabPanel><Box paddingBlock="space.200"><ReleaseLines data={data} onChanged={reload} /></Box></TabPanel>
        <TabPanel><Box paddingBlock="space.200"><Settings data={data} onChanged={reload} /></Box></TabPanel>
      </Tabs>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
