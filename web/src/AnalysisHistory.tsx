import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from './api';
import { hasRole } from './authentication';
import RoleControl from './RoleControl';
import { Icon } from './ConsoleIcons';
import { listEnum, listPage, useListReturn, useResultSelection } from './useResultSelection';
import { terminalStatuses, type HistoryJob, type Job } from './analysis';
import AsyncState from './AsyncState';
import { items, type Page } from './listData';
import { fmt, formatBytes } from './viewFormatting';

function AnalysisResult({ job }: { job: HistoryJob }) {
  const module = job.analysis?.module ?? 'c2';
  const network = module === 'network_anomaly';
  const warnings = [...(job.warnings ?? []), ...(network ? job.network_anomaly?.warnings ?? [] : [])];
  const warning = warnings.length ? <small className="warning">{warnings.join(' · ')}</small> : null;
  if (network || module === 'ddos_attack') {
    const summary = network ? job.network_anomaly?.summary : job.ddos_attack_summary;
    const label = network ? 'Network' : 'DDoS';
    const detailAvailability = !network && <small className="warning">DDoS detail limits unavailable in this list (truncation, lower bounds, report warnings). Open the analysis name for the full report.</small>;
    if (!summary) return <><strong>{label} summary unavailable</strong>{detailAvailability}{warning}</>;
    const count = summary[network ? 'issue_count' : 'finding_count'];
    return <><strong>{typeof count === 'number' ? count : 'Unavailable'}</strong> {label} {network ? 'issues' : 'findings'}
      <small>{typeof summary.verdict === 'string' ? summary.verdict : 'Verdict unavailable'}{!network && <> · {typeof summary.confidence === 'string' ? summary.confidence : 'Unavailable'} confidence</>}</small>
      {summary.coverage_complete !== true && <small className="warning">{summary.coverage_complete === false ? 'Coverage incomplete' : 'Coverage unavailable'}</small>}
      {summary.truncated === true && <small className="warning">Truncated</small>}
      {summary.counts_are_lower_bounds === true && <small className="warning">Counts are lower bounds</small>}
      {detailAvailability}{warning}</>;
  }
  const selection = job.candidate_selection;
  return <><small>C2</small><strong>{job.candidate_count ?? 'Unavailable'}</strong> candidates<small>{job.packet_count ?? 'Unavailable'} packets · {job.flow_count ?? 'Unavailable'} flows</small>
    {selection?.truncated === true && <small className="warning">{typeof selection.omitted_count === 'number' ? `${selection.omitted_count} candidates omitted` : 'Candidate list truncated'}</small>}
    {warning}</>;
}

const historyStatuses = ['CREATED', 'WAITING_FOR_SENSOR', 'CAPTURING', 'UPLOADING', 'INGESTING', 'ANALYZING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED'];
const historySortLabels: Record<string, string> = {
  '-created_at': 'Newest first', created_at: 'Oldest first',
  '-updated_at': 'Recently updated', updated_at: 'Least recently updated',
  name: 'Name: A to Z', '-name': 'Name: Z to A',
  status: 'Status: A to Z', '-status': 'Status: Z to A',
  source_type: 'Source: A to Z', '-source_type': 'Source: Z to A',
};
const historySorts = Object.keys(historySortLabels);
type HistoryListState = { page: number; search: string; status: string; source: string; sort: string };
function readHistoryList(params: URLSearchParams): HistoryListState {
  return { page: listPage(params), search: params.get('search') ?? '', status: listEnum(params, 'status', ['', ...historyStatuses]), source: listEnum(params, 'source_type', ['', 'SENSOR_CAPTURE', 'PCAP_UPLOAD']), sort: listEnum(params, 'sort', historySorts, '-created_at') };
}
function writeHistoryList(value: HistoryListState): URLSearchParams {
  const params = new URLSearchParams();
  if (value.page !== 1) params.set('page', String(value.page));
  if (value.search) params.set('search', value.search);
  if (value.status) params.set('status', value.status);
  if (value.source) params.set('source_type', value.source);
  if (value.sort !== '-created_at') params.set('sort', value.sort);
  return params;
}

export default function AnalysisHistory() {
  const client = useQueryClient();
  const navigation = useResultSelection(readHistoryList, writeHistoryList);
  const applied = navigation.value;
  const valid = navigation.unique && Number.isSafeInteger(applied.page) && applied.page > 0
    && ![applied.status, applied.source, applied.sort].includes('!invalid') && applied.search.length <= 200;
  const [draftState, setDraftState] = useState({ signature: navigation.signature, value: applied });
  if (draftState.signature !== navigation.signature) setDraftState({ signature: navigation.signature, value: applied });
  const draft = draftState.signature === navigation.signature ? draftState.value : applied;
  const setDraft = (value: HistoryListState) => setDraftState({ signature: navigation.signature, value });
  // Query navigation changes the list, not these pending mutation owners.
  const [editing, setEditing] = useState<{ job: HistoryJob; name: string; description: string }>();
  const [deleting, setDeleting] = useState<HistoryJob>();
  const parameters = new URLSearchParams({ page: String(applied.page), page_size: '50', sort: applied.sort, view: 'history' });
  if (applied.search) parameters.set('search', applied.search);
  if (applied.status) parameters.set('status', applied.status);
  if (applied.source) parameters.set('source_type', applied.source);
  const query = useQuery<Page<HistoryJob>, Error>({
    queryKey: ['analysis-history', navigation.signature],
    enabled: valid,
    queryFn: () => api.get(`/analysis-jobs?${parameters.toString()}`),
  });
  const listReturn = useListReturn(valid && !query.isPending, 'history-list-heading', query.data);
  const update = useMutation<Job, Error, { id: string; name: string; description: string }>({
    mutationFn: value => api.patch(`/analysis-jobs/${encodeURIComponent(value.id)}`, { name: value.name, description: value.description }),
    onSuccess: () => { setEditing(undefined); client.invalidateQueries({ queryKey: ['analysis-history'] }); },
  });
  const remove = useMutation<void, Error, string>({
    mutationFn: id => api.delete<void>(`/analysis-jobs/${encodeURIComponent(id)}`),
    onSuccess: () => { setDeleting(undefined); client.invalidateQueries({ queryKey: ['analysis-history'] }); },
  });
  const submitEdit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (editing) update.mutate({ id: editing.job.id, name: editing.name, description: editing.description });
  };
  return <>
    <header className="header-actions">
      <div>
        <p className="eyebrow">INVESTIGATION ARCHIVE</p>
        <h1 {...listReturn.headingProps}>Analysis history</h1>
        <p className="muted">Review, rename, annotate, or remove completed investigations. Captured evidence and detector settings remain immutable.</p>
      </div>
      <div className="actions">
        {hasRole('ANALYST') && <Link className="button-link secondary-link" to="/analyses/upload"><Icon name="upload"/>Upload PCAP</Link>}
        {hasRole('ANALYST') && <Link className="button-link" to="/analyses/new"><Icon name="plus"/>New analysis</Link>}
      </div>
    </header>
    <form className="panel history-filters" onSubmit={event => { event.preventDefault(); navigation.apply({ ...draft, search: draft.search.trim(), page: 1 }); }}>
      <label>Search<input maxLength={200} value={draft.search} onChange={event => setDraft({ ...draft, search: event.target.value })} placeholder="Name or analyst note" /></label>
      <label>Status<select value={draft.status} onChange={event => setDraft({ ...draft, status: event.target.value })}>
        <option value="">All statuses</option>
        {historyStatuses.map(value => <option key={value}>{value}</option>)}
      </select></label>
      <label>Source<select value={draft.source} onChange={event => setDraft({ ...draft, source: event.target.value })}>
        <option value="">All sources</option>
        <option value="SENSOR_CAPTURE">Sensor capture</option>
        <option value="PCAP_UPLOAD">PCAP upload</option>
      </select></label>
      <label>Sort analyses<select value={draft.sort} onChange={event => setDraft({ ...draft, sort: event.target.value })}>
        {historySorts.map(value => <option key={value} value={value}>{historySortLabels[value]}</option>)}
      </select></label>
      <button>Apply history filters</button>
    </form>
    {!valid ? <p role="alert">Invalid list filters. Correct the filters and apply again.</p> : <AsyncState query={query} empty={data => items(data).length === 0}>{data => <div className="table-wrap">
      <table aria-label="Analysis history">
        <thead><tr><th>Analysis</th><th>Source</th><th>Status</th><th>Observed range</th><th>Created</th><th>Results</th><th>Manage</th></tr></thead>
        <tbody>{items(data).map(job => <tr key={job.id}>
          <td>
            <Link {...listReturn.linkProps(job.id)} to={`/analyses/${encodeURIComponent(job.id)}`}>{job.name}</Link>
            <small>{job.description || job.id}</small>
          </td>
          <td>{job.source_type === 'PCAP_UPLOAD' ? <>
            <strong>PCAP upload</strong>
            <small>{job.source?.filename} · {formatBytes(job.source?.size_bytes)}</small>
          </> : <>
            <strong>{job.mode === 'HISTORICAL' ? 'Historical sensors' : 'Live sensors'}</strong>
            <small>{job.sensor_count ?? job.sensor_ids?.length ?? 0} sensor(s)</small>
          </>}</td>
          <td><span className={`badge ${job.status.toLowerCase()}`}>{job.status}</span></td>
          <td>{fmt(job.start_time)}<small>to {fmt(job.end_time)}</small></td>
          <td>{fmt(job.created_at)}</td>
          <td><AnalysisResult job={job}/></td>
          <td><div className="row-actions">
            <RoleControl minimum="ANALYST"><button type="button" className="secondary" aria-label={`Edit ${job.name}`} onClick={() => setEditing({ job, name: job.name, description: job.description ?? '' })}>Edit</button></RoleControl>
            <RoleControl minimum="ANALYST"><button type="button" className="danger" aria-label={`Delete ${job.name}`} disabled={!terminalStatuses.has(job.status)} title={terminalStatuses.has(job.status) ? 'Delete analysis' : 'Only terminal analyses can be deleted'} onClick={() => setDeleting(job)}>Delete</button></RoleControl>
          </div></td>
        </tr>)}</tbody>
      </table>
    </div>}</AsyncState>}
    {valid && query.data && !Array.isArray(query.data) && query.data.total !== undefined && query.data.page !== undefined && query.data.page_size !== undefined && <div className="pagination">
      <span>Analyses {query.data.items.length ? (query.data.page - 1) * query.data.page_size + 1 : 0}–{query.data.items.length ? Math.min(query.data.page * query.data.page_size, query.data.total) : 0} of {query.data.total}</span>
      <div className="row-actions">
        <button type="button" className="secondary" disabled={query.data.page <= 1} onClick={() => navigation.apply({ ...applied, page: Math.max(1, query.data!.page! - 1) })}>Previous analyses</button>
        <button type="button" className="secondary" disabled={query.data.page * query.data.page_size >= query.data.total} onClick={() => navigation.apply({ ...applied, page: query.data!.page! + 1 })}>Next analyses</button>
      </div>
    </div>}
    {editing && <div className="dialog-backdrop"><RoleControl minimum="ANALYST">
      <form className="panel dialog form" role="dialog" aria-modal="true" aria-labelledby="edit-analysis-title" onSubmit={submitEdit}>
        <h2 id="edit-analysis-title">Edit analysis metadata</h2>
        <p className="muted">Results, source packets, time range, and detector settings cannot be changed. Create a reanalysis to change detection parameters.</p>
        <label>Analysis name<input value={editing.name} maxLength={200} onChange={event => setEditing({ ...editing, name: event.target.value })} required /></label>
        <label>Analyst note<textarea value={editing.description} maxLength={5000} rows={5} onChange={event => setEditing({ ...editing, description: event.target.value })} /></label>
        {update.error && <p role="alert" className="error-text">{update.error.message}</p>}
        <div className="actions">
          <button disabled={update.isPending}>{update.isPending ? 'Saving…' : 'Save changes'}</button>
          <button type="button" className="secondary" onClick={() => setEditing(undefined)}>Cancel</button>
        </div>
      </form>
    </RoleControl></div>}
    {deleting && <div className="dialog-backdrop">
      <section className="panel dialog" role="dialog" aria-modal="true" aria-labelledby="delete-analysis-title">
        <h2 id="delete-analysis-title">Delete analysis</h2>
        <p>Delete <strong>{deleting.name}</strong>, its candidates, and generated PCAP exports? This action cannot be undone.</p>
        {remove.error && <p role="alert" className="error-text">{remove.error.message}</p>}
        <div className="actions">
          <button type="button" className="danger" disabled={remove.isPending} onClick={() => remove.mutate(deleting.id)}>{remove.isPending ? 'Deleting…' : 'Delete permanently'}</button>
          <button type="button" className="secondary" onClick={() => setDeleting(undefined)}>Cancel</button>
        </div>
      </section>
    </div>}
  </>;
}
