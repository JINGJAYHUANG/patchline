import React, { useEffect, useState } from 'react';
import ForgeReconciler, { SectionMessage, Spinner, Stack, Text } from '@forge/react';
import { invoke, rovo } from '@forge/bridge';
import { Record, RecordForm } from './record.jsx';

function App() {
  const [data, setData] = useState(null);
  const [rovoEnabled, setRovoEnabled] = useState(false);
  const load = () => invoke('vuln', {}).then(setData).catch((e) => setData({ ok: false, error: String(e?.message ?? e) }));
  useEffect(() => {
    load();
    rovo.isEnabled().then(setRovoEnabled).catch(() => setRovoEnabled(false));
  }, []);
  if (!data) return <Spinner label="Loading Patchline" />;
  if (!data.ok) return <SectionMessage appearance="warning" title="Patchline could not load"><Text>{data.error}</Text></SectionMessage>;
  if (!data.record) {
    return (
      <Stack space="space.150">
        <Text>{`No Patchline record on ${data.issueKey ?? 'this work item'} yet.`}</Text>
        <RecordForm issueKey={data.issueKey} severities={data.severities} onSaved={load} />
      </Stack>
    );
  }
  return <Record data={data} reload={load} rovoEnabled={rovoEnabled} />;
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);

