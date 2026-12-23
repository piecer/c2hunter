import { Fragment, type FormEvent, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { hashKey, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, ApiError } from './api';
import type { Job, DetectorWeights } from './analysis';
import type { Candidate, ScoreAdjustment } from './candidate';
import type { PayloadSignature } from './payloadSignature';
import type { InvestigationSelection } from './AIInvestigationPanel';
import type { useCandidateDetailSelection } from './useCandidateDetailSelection';
import AsyncState from './AsyncState';
import { items, type Page } from './listData';
import { fmt, formatBytes, formatValue, pcapDownloadNotice } from './viewFormatting';
import { captureAuthentication, currentAuthentication } from './authentication';
import { useReportLanguage } from './reportLanguageContext';
import TrafficReanalysisActions from './TrafficReanalysisActions';
import { readTrafficSelection } from './reanalysisTrafficSelection';
import { adjustmentLabel, detectorLabel, evidenceLabel, metricLabel } from './detectionLabels';
import MetricValue from './MetricValue';
import { idempotencyKey } from './idempotencyKey';
import { directions } from './analysis';
import RoleControl from './RoleControl';
import DevelopmentApproval from './DevelopmentApproval';
import { runPcapExportLifecycle } from './pcapExportLifecycle';
import DevelopmentHistory from './DevelopmentHistory';
import { instant } from './publicationObservations';

import { type FlowLabel, type GuidanceSource, refreshFlowLabels, useFlowLabelPages, useGuidanceSource, usePublicationChanges } from './useGuidanceSource';

type FlowRecordReview = { flow_id: string; job_id: string; sensor_id?: string; timestamp: string; source_ip: string; destination_ip: string; source_port?: number; destination_port?: number; internal_ip?: string; external_ip?: string; service_port?: number; protocol: string; direction: string; packet_count?: number; total_bytes?: number; payload_hash?: string; payload_prefix_hash?: string; payload_length?: number; payload_entropy?: number; payload_printable_ratio?: number; payload_simhash?: string; payload_feature_version?: string; has_payload: boolean; current_label?: FlowLabel | null; current_label_unresolved?: boolean };

type PayloadPreview = { flow_id: string; payload_hex: string; payload_ascii: string; sample_bytes: number; payload_length?: number; truncated: boolean; payload_hash?: string };

type DetectionCondition = { evidence_type: string; detector: string; contribution: number; weighted_contribution: number; description: string; metrics: Record<string, unknown> };

type DetectionRecommendation = { id?: string; kind: string; detector?: string; current_value?: number; recommended_value?: number; projected_score: number; score_gain: number; rationale: string; risk: string; risk_note: string; reanalysis?: { minimum_candidate_score: number; detector_weights: DetectorWeights } };

type DetectionGuidance = { flow_id: string; candidate_ip: string; actual_publication?: unknown; publication_policy?: unknown; rescore_candidate_present?: boolean; initially_detected: boolean; suppressed_by_policy: boolean; current_score: number; minimum_candidate_score: number; score_gap: number; conditions: DetectionCondition[]; adjustments: ScoreAdjustment[]; recommendations: DetectionRecommendation[]; recommended_reanalysis?: { minimum_candidate_score: number; detector_weights: DetectorWeights } | null; warnings: string[] };

import FlowFilterReuse from './FlowFilterReuse';
import { type FlowFilterDraft, type FlowFilterSet, newFlowFilter, defaultFlowFilters, serializedFlowFilter } from './flowFilterText';

function flowLabelText(flow: FlowRecordReview) {
  return flow.current_label_unresolved ? 'Unresolved label' : flow.current_label?.verdict ?? 'Unreviewed';
}

function flowFilterTokens(filter: FlowFilterDraft) {
  return [
    filter.candidateIp.trim(),
    filter.direction,
    filter.protocol.trim().toUpperCase(),
    filter.port && `Service :${filter.port}`,
    filter.sourcePort && `Source :${filter.sourcePort}`,
    filter.destinationPort && `Destination :${filter.destinationPort}`,
    filter.payloadOnly && 'Has payload',
  ].filter(Boolean) as string[];
}

function FlowFilterGroup({ kind, index, filter, onChange, onRemove }: { kind: 'Filter' | 'Filter out'; index: number; filter: FlowFilterDraft; onChange: (filter: FlowFilterDraft) => void; onRemove: () => void }) {
  const prefix = `${kind} ${index + 1}`;
  const tokens = flowFilterTokens(filter);
  return <fieldset className={`flow-filter-group ${kind === 'Filter out' ? 'exclude' : 'include'}`}><legend className="sr-only">{prefix}</legend><div className="flow-filter-card-heading"><div className="flow-filter-card-title"><span>{kind === 'Filter out' ? 'EXCLUDE' : 'INCLUDE'}</span><strong>{String(index + 1).padStart(2, '0')}</strong></div><div className="flow-filter-tokens" aria-label={`${prefix} summary`}>{tokens.length ? tokens.map(token => <span key={token}>{token}</span>) : <span className="empty">No conditions yet</span>}</div><button type="button" className="flow-filter-remove" aria-label={`Remove ${prefix}`} title={`Remove ${prefix}`} onClick={onRemove}>×</button></div><div className="flow-filter-primary"><label><span>Endpoint IP / CIDR</span><input aria-label={`${prefix} endpoint IP or CIDR`} value={filter.candidateIp} onChange={event => onChange({ ...filter, candidateIp: event.target.value })} placeholder="203.0.113.10 or /24" /></label><label><span>Protocol</span><input aria-label={`${prefix} protocol`} value={filter.protocol} onChange={event => onChange({ ...filter, protocol: event.target.value })} placeholder="TCP, UDP…" /></label><label><span>Service port</span><input aria-label={`${prefix} external service port`} value={filter.port} onChange={event => onChange({ ...filter, port: event.target.value })} type="number" min="0" max="65535" placeholder="Any" /></label><label className="flow-filter-toggle"><input aria-label={`${prefix} payload only`} type="checkbox" checked={filter.payloadOnly} onChange={event => onChange({ ...filter, payloadOnly: event.target.checked })} /><span>Has payload</span></label></div><details className="flow-filter-advanced"><summary><span>Advanced conditions</span><small>Direction · Source port · Destination port</small></summary><div><label><span>Direction</span><select aria-label={`${prefix} direction`} value={filter.direction} onChange={event => onChange({ ...filter, direction: event.target.value })}><option value="">Any direction</option>{directions.map(direction => <option key={direction}>{direction}</option>)}</select></label><label><span>Source port</span><input aria-label={`${prefix} source port`} value={filter.sourcePort} onChange={event => onChange({ ...filter, sourcePort: event.target.value })} type="number" min="0" max="65535" placeholder="Any" /></label><label><span>Destination port</span><input aria-label={`${prefix} destination port`} value={filter.destinationPort} onChange={event => onChange({ ...filter, destinationPort: event.target.value })} type="number" min="0" max="65535" placeholder="Any" /></label></div></details></fieldset>;
}

function flowScrollProps(label: string, active = true) {
  return active ? { tabIndex: 0, role: 'region', 'aria-label': label } : {};
}

function RetainedFlowScopeWarning() {
  return <div className="warning" aria-label="Retained source flow scope">
    <p lang="en">These are retained source flows and can include traffic outside Target IP, including other hosts sharing the same peer. This is raw-source browsing, not the target-scoped analysis input; row totals are not target-analyzed counts. Existing traffic selection and table filters still apply.</p>
    <p lang="ko">이 표는 보존된 원본 flow 조회이며 같은 피어와 통신하는 다른 호스트 등 대상 IP 범위 밖 트래픽을 포함할 수 있습니다. 대상 IP로 제한한 분석 입력 자체가 아닙니다. 행 수는 대상 IP에 대해 분석된 수가 아니며 기존 트래픽 선택과 표 필터는 계속 적용됩니다.</p>
  </div>;
}

type JobReviewProps = { job: Job; visible?: boolean; onInvestigate: (ip: string, side: InvestigationSelection['side']) => void };

export function JobFlowReviewPanel({ job, visible = true, onInvestigate }: JobReviewProps) {
  // A refresh can replace the only pristine row before Work is opened.
  // Observe the job from its first render, but keep flow reads lazy and
  // retain the same draft/operation owners across later tab switches.
  const publications = usePublicationChanges(job.id, job);
  const [opened, setOpened] = useState(visible);
  useLayoutEffect(() => { if (visible) setOpened(true); }, [visible]);
  if (!visible && !opened) return null;
  return <JobFlowWorkspace job={job} visible={visible} onInvestigate={onInvestigate} publications={publications}/>;
}

function JobFlowWorkspace({ job, onInvestigate, visible, publications }: Required<JobReviewProps> & { publications: ReturnType<typeof usePublicationChanges> }) {
  const jobId = job.id;
  const trafficSelection = readTrafficSelection(job);
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const [draft, setDraft] = useState<FlowFilterSet>(defaultFlowFilters);
  const [filters, setFilters] = useState<FlowFilterSet>(defaultFlowFilters);
  const [page, setPage] = useState(1);
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState('');
  const [exportError, setExportError] = useState('');
  const exportGeneration = useRef(0);
  useEffect(() => {
    exportGeneration.current += 1;
    setDraft(defaultFlowFilters());
    setFilters(defaultFlowFilters());
    setPage(1);
    setExportNotice('');
    setExportError('');
    return () => {
      // Invalidate every request-local callback. The lifecycle's shared
      // cancel-once guard then acknowledges and cancels an active export once.
      exportGeneration.current += 1;
    };
  }, [jobId]);
  const client = useQueryClient();
  const queryKey = ['job-flows', jobId, filters, page];
  const pageHash = hashKey(queryKey);
  const flowEpoch = useFlowLabelPages(jobId, pageHash);
  const query = useQuery<Page<FlowRecordReview>, Error>({
    queryKey,
    meta: { flowEpoch },
    queryFn: () => {
      const parameters = new URLSearchParams({ page: String(page), page_size: '50' });
      filters.include.map(serializedFlowFilter).filter(filter => Object.keys(filter).length).forEach(filter => parameters.append('include_filter', JSON.stringify(filter)));
      filters.exclude.map(serializedFlowFilter).filter(filter => Object.keys(filter).length).forEach(filter => parameters.append('exclude_filter', JSON.stringify(filter)));
      return api.get(`/analysis-jobs/${encodeURIComponent(jobId)}/flows?${parameters.toString()}`);
    },
  });
  const previousPage = useRef(pageHash);
  useEffect(() => {
    // A departed list read can otherwise clear a later save's invalidation
    // and revive stale labels on a warm return to the previous filter.
    const departed = previousPage.current;
    previousPage.current = pageHash;
    if (departed !== pageHash) void client.cancelQueries({ type: 'inactive', predicate: query => query.queryHash === departed });
  }, [client, pageHash]);
  const applyFilters = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setExportNotice('');
    setExportError('');
    setPage(1);
    setFilters({ include: draft.include.map(filter => ({ ...filter })), exclude: draft.exclude.map(filter => ({ ...filter })) });
  };
  const resetFilters = () => {
    setExportNotice('');
    setExportError('');
    setDraft(defaultFlowFilters());
    setFilters(defaultFlowFilters());
    setPage(1);
  };
  const filtersDirty = JSON.stringify(draft) !== JSON.stringify(filters);
  const downloadFilteredCapture = async () => {
    const generation = ++exportGeneration.current;
      const exportAuthority = captureAuthentication();
    setExporting(true);
    setExportNotice('');
    setExportError('');
    try {
      const includeFilters = filters.include.map(serializedFlowFilter).filter(filter => Object.keys(filter).length);
      const excludeFilters = filters.exclude.map(serializedFlowFilter).filter(filter => Object.keys(filter).length);
      const exported = await runPcapExportLifecycle(
        { job_id: jobId, include_filters: includeFilters, exclude_filters: excludeFilters },
        {
          create: body => api.post('/pcap-exports', body),
          poll: path => api.get(path),
          // Named-session work is never cancelled automatically on retirement.
          cancel: path => exportAuthority.authKind === 'session' || !currentAuthentication(exportAuthority) ? Promise.resolve(undefined) : api.post(path, {}),
          download: api.download,
          isCurrent: () => generation === exportGeneration.current && currentAuthentication(exportAuthority),
          onStatus: value => {
            if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
            const progress = value.progress?.percent;
            setExportNotice(`Filtered capture ${value.status.toLowerCase()}${progress === undefined ? '' : ` (${progress}%)`}.`);
          },
        },
      );
      if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
      setExportNotice(pcapDownloadNotice(exported, 'filtered capture'));
    } catch (error) {
      if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
      setExportError(error instanceof Error ? error.message : 'Filtered capture download failed.');
    } finally {
      if (generation === exportGeneration.current) setExporting(false);
    }
  };
  return <section className={visible ? "panel compact" : undefined} aria-label={visible ? undefined : "Flow operation status"}><TrafficReanalysisActions job={job} intentOwner={JSON.stringify([draft, filters])} selection={{ include_filters: filters.include.map(serializedFlowFilter).filter(filter => Object.keys(filter).length), exclude_filters: filters.exclude.map(serializedFlowFilter).filter(filter => Object.keys(filter).length) }} visible={visible}/>{visible && <><h2 id="job-flow-heading" tabIndex={-1}>All analysis flows</h2><RetainedFlowScopeWarning/><FlowFilterReuse key={jobId} draft={draft} onApply={next => { setDraft(next); setFilters(next); setPage(1); setExportNotice(''); setExportError(''); }}/>{trafficSelection && <><p>{t('This table reviews only this child’s selected traffic; it does not preview the full original source.', '이 표는 자식 작업에서 선택된 트래픽만 검토하며 전체 원본을 미리 보여주지 않습니다.')}</p><p>{t('New criteria replace the selection against the original retained source, not just this child’s rows.', '새 조건은 이 자식 작업의 행이 아니라 보존된 원본 전체에 대해 선택을 대체합니다.')}</p><Link to={`/analyses/${encodeURIComponent(trafficSelection.source_job_id)}`}>{t('Review original traffic to choose replacement criteria', '원본 트래픽에서 대체 조건 검토')}</Link></>}<p className="muted">Build a focused review queue, then remove known noise. Conditions inside each group are combined.</p><form className="flow-filter-builder" onSubmit={applyFilters}><section className="flow-filter-section include"><div className="flow-filter-heading"><div><span className="flow-filter-eyebrow">MATCH ANY GROUP</span><h3>Include flows</h3><p className="muted">Narrow the review queue to relevant traffic. Up to 20 groups.</p></div><button type="button" className="flow-filter-add" aria-label="Add filter" disabled={draft.include.length >= 20} onClick={() => setDraft(current => ({ ...current, include: [...current.include, newFlowFilter()] }))}><span>+</span> Add group</button></div>{draft.include.map((filter, index) => <FlowFilterGroup key={`include-${index}`} kind="Filter" index={index} filter={filter} onChange={updated => setDraft(current => ({ ...current, include: current.include.map((item, itemIndex) => itemIndex === index ? updated : item) }))} onRemove={() => setDraft(current => ({ ...current, include: current.include.filter((_, itemIndex) => itemIndex !== index) }))} />)}{draft.include.length === 0 && <div className="flow-filter-empty"><strong>No include filters</strong><span>All flows will be considered before exclusions.</span></div>}</section><section className="flow-filter-section exclude"><div className="flow-filter-heading"><div><span className="flow-filter-eyebrow">REMOVE ANY MATCH</span><h3>Filter out patterns</h3><p className="muted">Hide known noise, infrastructure, or reviewed traffic. Up to 20 patterns.</p></div><button type="button" className="flow-filter-add exclude" aria-label="Add filter out" disabled={draft.exclude.length >= 20} onClick={() => setDraft(current => ({ ...current, exclude: [...current.exclude, newFlowFilter()] }))}><span>+</span> Add pattern</button></div>{draft.exclude.map((filter, index) => <FlowFilterGroup key={`exclude-${index}`} kind="Filter out" index={index} filter={filter} onChange={updated => setDraft(current => ({ ...current, exclude: current.exclude.map((item, itemIndex) => itemIndex === index ? updated : item) }))} onRemove={() => setDraft(current => ({ ...current, exclude: current.exclude.filter((_, itemIndex) => itemIndex !== index) }))} />)}{draft.exclude.length === 0 && <div className="flow-filter-empty exclude"><strong>No filter-out patterns configured</strong><span>Add trusted IPs, CIDRs, or protocol patterns to remove noise.</span></div>}</section><div className="flow-filter-toolbar"><div><span className={`flow-filter-state ${filtersDirty ? 'dirty' : ''}`}>{filtersDirty ? 'Unapplied changes' : 'Filters applied'}</span><small>{draft.include.length} include · {draft.exclude.length} exclude groups</small></div><div className="actions"><button type="button" className="secondary" onClick={resetFilters}>Reset</button><button disabled={!filtersDirty}>Apply filters</button></div></div></form><div className="flow-export-actions"><div><strong>Filtered packet capture</strong><p className="muted">Exports decoded packets using the last applied filters. Payload-only applies per packet.</p></div><RoleControl minimum="ANALYST"><button type="button" disabled={exporting} onClick={downloadFilteredCapture}>{exporting ? 'Preparing capture…' : 'Download filtered capture'}</button></RoleControl></div></>}{exporting && !visible && !exportNotice && <p role="status">Preparing capture…</p>}{exportNotice && <p role="status" className="success">{exportNotice}</p>}{exportError && <p role="alert" className="error">{exportError}</p>}
    <AsyncState query={query} empty={data => items(data).length === 0}>{data => <>
      <div className="table-wrap" {...flowScrollProps('Scrollable analysis flows', visible)}><table aria-label={visible ? "Analysis flows" : "Flow operation status"}>
        {visible && <thead><tr><th>Observed</th><th>Direction</th><th>Endpoints</th><th>Protocol</th><th>Volume</th><th>Payload features</th><th>Current label</th><th>Review</th></tr></thead>}
        <tbody>{items(data).map(flow => <FlowReviewRow key={flow.flow_id} flow={flow} dataset={job.dataset_id} pageHash={pageHash} publications={publications} onInvestigate={onInvestigate} visible={visible} />)}</tbody>
      </table></div>
      {visible && <FlowPagination data={data} page={page} onPage={setPage}/>}
    </>}</AsyncState>
    {visible && job.dataset_id && <RoleControl minimum="ANALYST"><DevelopmentHistory jobId={job.id} dataset={job.dataset_id}/></RoleControl>}
  </section>;
}

function FlowPagination({ data, page, onPage }: { data: Page<FlowRecordReview>; page: number; onPage: (page: number) => void }) {
  const pageSize = data.page_size ?? 50;
  const total = data.total ?? items(data).length;
  const current = data.page ?? page;
  return <div className="pagination"><span>Flows {(current - 1) * pageSize + 1}–{Math.min(current * pageSize, total)} of {total}</span><div className="row-actions"><button type="button" className="secondary" disabled={page <= 1} onClick={() => onPage(Math.max(1, page - 1))}>Previous flows</button><button type="button" className="secondary" disabled={page * pageSize >= total} onClick={() => onPage(page + 1)}>Next flows</button></div></div>;
}

function useFlowOwnerLifetime() {
  const lifetime = useRef(false);
  useLayoutEffect(() => {
    // StrictMode replays setup; real remounts get a different lifetime ref.
    lifetime.current = true;
    // Revoke before destination layout callbacks, not just passive cleanup.
    return () => { lifetime.current = false; };
  }, []);
  return lifetime;
}

type FlowAuthority = { current: boolean; sourceCurrent?: () => boolean };

function flowAuthorityCurrent(authority?: FlowAuthority) {
  if (!authority) return true;
  if (authority.current && authority.sourceCurrent && !authority.sourceCurrent()) authority.current = false;
  return authority.current;
}

type RetainedFlowOwner = { key: string; flow: FlowRecordReview; scope: string; page: number; authority: FlowAuthority; retention: { pinned: boolean; pending: boolean } };

export function FlowReviewPanel({ candidate, navigation, visible = true, available = true }: { candidate: Candidate; navigation: ReturnType<typeof useCandidateDetailSelection>; visible?: boolean; available?: boolean }) {
  const client = useQueryClient();
  const lifetime = useFlowOwnerLifetime();
  const publications = usePublicationChanges(candidate.job_id, client.getQueryData<Job>(['job', candidate.job_id]));
  const page = navigation.page;
  const [selected, setSelected] = useState<string>();
  const restoredIntent = useRef('');

  // Retain operation owners independently of the current query page and presentation.
  const [owners, setOwners] = useState<RetainedFlowOwner[]>([]);
  const currentOwners = useRef(owners);
  const updateOwners = useCallback((update: (current: RetainedFlowOwner[]) => RetainedFlowOwner[]) => {
    const next = update(currentOwners.current);
    currentOwners.current = next;
    setOwners(next);
  }, []);
  const [capacityNotice, setCapacityNotice] = useState('');
  const scope = JSON.stringify([candidate.id, candidate.job_id, candidate.candidate_ip]);
  const retentionChanged = useCallback(() => {
    updateOwners(current => {
      const kept = current.filter(owner => owner.key === selected || owner.retention.pinned);
      current.filter(owner => !kept.includes(owner)).forEach(owner => { owner.authority.current = false; });
      return kept.length === current.length ? current : kept;
    });
  }, [selected, updateOwners]);
  const releaseOwner = (owner: RetainedFlowOwner) => {
    if (owner.retention.pending) return;
    owner.authority.current = false;
    updateOwners(current => current.filter(item => item !== owner));
    if (selected === owner.key) { setSelected(undefined); navigation.changeFlow(); }
    setCapacityNotice('');
  };
  const queryKey = ['candidate-flows', candidate.job_id, candidate.candidate_ip, page];
  const flowEpoch = useFlowLabelPages(candidate.job_id, hashKey(queryKey));
  const query = useQuery<Page<FlowRecordReview>, Error>({
    queryKey,
    meta: { flowEpoch },
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(candidate.job_id ?? '')}/flows?candidate_ip=${encodeURIComponent(candidate.candidate_ip)}&page=${page}&page_size=50&analysis_scope=true`),
    enabled: visible && available && Boolean(candidate.job_id),
  });
  const sourceUnavailable = query.error instanceof ApiError && [403, 404, 410].includes(query.error.status);
  if (navigation.flow && (sourceUnavailable || (query.isSuccess && (!items(query.data).some(flow => flow.flow_id === navigation.flow && flow.job_id === candidate.job_id) || (query.data?.page !== undefined && query.data.page !== page))))) navigation.retireFlowEntry(navigation.entryKey);

  const historyRetired = navigation.flowEntryRetired(navigation.entryKey);
  const newAuthority = (flow: FlowRecordReview): FlowAuthority => ({ current: true, sourceCurrent: () => {
    const source = client.getQueryState<Candidate, Error>(['candidate', candidate.id]);
    const flows = client.getQueryState<Page<FlowRecordReview>, Error>(['candidate-flows', candidate.job_id, candidate.candidate_ip, page]);
    const retired = (error: Error | null | undefined) => error instanceof ApiError && [403, 404, 410].includes(error.status);
    return Boolean(lifetime.current && source?.data && source.data.job_id && source.data.evidence === candidate.evidence && JSON.stringify([source.data.id, source.data.job_id, source.data.candidate_ip]) === scope &&
      !retired(source.error) && flows?.data && (flows.data.page === undefined || flows.data.page === page) && !retired(flows.error) && items(flows.data).some(item => item.flow_id === flow.flow_id && item.job_id === flow.job_id));
  } });
  // Revocation is separate from operation lifetime. Never reauthorize a captured callback.
  for (const owner of owners) {
    if (!available || !candidate.job_id || owner.scope !== scope || sourceUnavailable || !flowAuthorityCurrent(owner.authority) ||
        (owner.page === page && query.isSuccess && !items(query.data).some(flow => flow.flow_id === owner.flow.flow_id && flow.job_id === owner.flow.job_id))) {
      owner.authority.current = false;

    }
  }
  const inspect = (flow: FlowRecordReview, explicit = true) => {
    const nextAuthority = newAuthority(flow);
    if (!available || sourceUnavailable || !candidate.job_id || flow.job_id !== candidate.job_id || (query.data?.page !== undefined && query.data.page !== page) || !flowAuthorityCurrent(nextAuthority)) return;
    const key = JSON.stringify([scope, flow.flow_id]);
    if (!explicit && historyRetired) return;
    const liveOwners = currentOwners.current;
    const retained = liveOwners.filter(owner => owner.key === key || owner.retention.pinned);
    const existing = retained.find(owner => owner.key === key);
    if (!existing && retained.length >= 8) {
      setCapacityNotice('Limit: 8 retained flow reviews. Acknowledge a result or explicitly discard an idle draft to release space. Pending work cannot be released.');
      return;
    }
    liveOwners.filter(owner => !retained.includes(owner)).forEach(owner => { owner.authority.current = false; });
    updateOwners(() => existing ? retained.map(owner => owner === existing ? { ...owner, page, authority: flowAuthorityCurrent(owner.authority) ? owner.authority : nextAuthority } : owner)
      : [...retained, { key, flow, scope, page, authority: nextAuthority, retention: { pinned: false, pending: false } }]);
    setCapacityNotice('');
    setSelected(key);
    if (explicit) navigation.changeFlow(flow.flow_id, page, historyRetired);
  };
  useEffect(() => {
    const intent = JSON.stringify([scope, page, navigation.flow, navigation.entryKey]);
    if (!visible || !navigation.flow) { restoredIntent.current = ''; return; }
    if (!query.data || restoredIntent.current === intent) return;
    restoredIntent.current = intent;
    const flow = items(query.data).find(item => item.flow_id === navigation.flow && item.job_id === candidate.job_id);
    if (flow) inspect(flow, false);
  });
  const selectedKey = navigation.flow ? JSON.stringify([scope, navigation.flow]) : undefined;
  const flowMissing = visible && navigation.flow && query.data && (!items(query.data).some(flow => flow.flow_id === navigation.flow && flow.job_id === candidate.job_id) || (query.data.page !== undefined && query.data.page !== page) || historyRetired);
  return <section className={visible ? "panel compact" : undefined}>
    {visible && <><h2>Flow review</h2><div className="warning" aria-label="Analysis-scoped candidate flows"><p lang="en">Analysis target scope is applied to this list. Broader retained source traffic is available in All analysis flows. Existing capture/PCAP export actions retain their original source and filter scope and may include traffic outside Target IP.</p><p lang="ko">이 목록에는 분석 대상 IP 범위가 적용됩니다. 더 넓은 보존 원본 트래픽은 All analysis flows에서 확인하세요. 기존 캡처·PCAP 내보내기는 원래 원본과 필터 범위를 유지하므로 대상 IP 밖 트래픽을 포함할 수 있습니다.</p></div><p className="muted">Inspect a retained payload only when needed, then record an analyst verdict. C2 labels can create a reusable, non-reversible payload signature for future analyses.</p>
      {!candidate.job_id ? <p>The source analysis is unavailable, so its flows cannot be reviewed.</p> : <AsyncState query={query} empty={data => items(data).length === 0}>{data => <>
        <div className="table-wrap" {...flowScrollProps('Scrollable candidate flows')}><table aria-label="Candidate flows"><thead><tr><th>Observed</th><th>Endpoints</th><th>Current label</th><th>Review</th></tr></thead><tbody>{items(data).map(flow => <tr key={flow.flow_id}>
          <td>{fmt(flow.timestamp)}</td><td>{flow.source_ip} → {flow.destination_ip}<small>{flow.protocol} · {flow.direction}</small></td><td>{flowLabelText(flow)}</td>
          <td><button type="button" aria-expanded={selectedKey === JSON.stringify([scope, flow.flow_id])} onClick={() => inspect(flow)}>Inspect flow {flow.flow_id}</button></td>
        </tr>)}</tbody></table></div><FlowPagination data={data} page={page} onPage={next => { setSelected(undefined); navigation.changeFlow(undefined, next); }}/>
      </>}</AsyncState>}
    </>}
    {visible && <p aria-label="Flow review retention">{owners.length} of 8 retained flow reviews. All source flow pages remain available.</p>}
    {capacityNotice && <p role="alert">{capacityNotice}</p>}
    {flowMissing && <p role="status">Selected flow is not available on this source page. Select a retained flow explicitly.</p>}
    <div className="table-wrap" {...flowScrollProps('Scrollable selected flow', visible && owners.length > 0)}><table aria-label="Selected candidate flow">{owners.map(owner => {
      // A failed refetch still has the last accepted page. Never substitute the
      // label from initial inspection for it, even for a pinned off-page draft.
      const accepted = owner.page === page ? query.data : client.getQueryData<Page<FlowRecordReview>>(['candidate-flows', candidate.job_id, candidate.candidate_ip, owner.page]);
      const currentFlow = available && owner.authority.current && owner.scope === scope && accepted && (accepted.page === undefined || accepted.page === owner.page)
        ? items(accepted).find(flow => flow.flow_id === owner.flow.flow_id && flow.job_id === owner.flow.job_id)
        : undefined;
      const flow = currentFlow ? { ...owner.flow, current_label: currentFlow.current_label, current_label_unresolved: currentFlow.current_label_unresolved } : owner.flow;
      const pageHash = hashKey(['candidate-flows', candidate.job_id, candidate.candidate_ip, owner.page]);
      return <tbody key={owner.key} aria-label={`Retained flow review ${owner.flow.flow_id}`}><FlowReviewRow flow={flow} pageHash={pageHash} publications={publications} authority={owner.authority} retention={owner.retention} onRetentionChange={retentionChanged} onRelease={() => releaseOwner(owner)} candidate={candidate} visible={visible && !historyRetired && selectedKey === owner.key && owner.page === page && owner.authority.current}/></tbody>;
    })}</table></div>
  </section>;
}

type GuidanceRead = { source: GuidanceSource; token?: FlowAuthority };

class UnconfirmedApproval extends Error {}

function FlowReviewRow({ flow, dataset, pageHash, publications, candidate, onInvestigate, visible = true, authority, retention, onRetentionChange, onRelease }: { dataset?: string; pageHash: string; publications: ReturnType<typeof usePublicationChanges>; retention?: RetainedFlowOwner['retention']; onRetentionChange?: () => void; onRelease?: () => void; authority?: FlowAuthority; visible?: boolean; flow: FlowRecordReview; candidate?: Candidate; onInvestigate?: (ip: string, side: InvestigationSelection['side']) => void }) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const lifetime = useFlowOwnerLifetime();
  const [epoch] = useState(() => captureAuthentication().epoch);
  // Also fence job-flow rows, which have no candidate source authority token.
  const authorityCurrent = (token?: FlowAuthority) => lifetime.current && captureAuthentication().epoch === epoch && flowAuthorityCurrent(token);
  const [verdict, setVerdict] = useState<FlowLabel['verdict']>();
  const [confidence, setConfidence] = useState<'CONFIRMED' | 'HIGH' | 'MEDIUM'>('HIGH');
  const [note, setNote] = useState('');
  const [createSignature, setCreateSignature] = useState(true);
  const [signatureName, setSignatureName] = useState('');
  const [savedNotice, setNotice] = useState<string | { revision: string }>('');
  const requireAuthority = (token?: FlowAuthority) => { if (!authorityCurrent(token)) throw new Error('Flow source changed or unavailable. Select the flow again.'); };
  const admitted = useRef(new Set<string>());
  const admit = (kind: string, token: FlowAuthority | undefined, operation: () => void) => {
    if (!authorityCurrent(token) || admitted.current.has(kind)) return;
    admitted.current.add(kind);
    if (retention) { retention.pending = true; retention.pinned = true; }
    operation();
  };
  const preview = useMutation<PayloadPreview, Error, FlowAuthority | undefined>({
    mutationFn: token => { requireAuthority(token); return api.get(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/flows/${encodeURIComponent(flow.flow_id)}/payload-preview`); },
    onSettled: () => { admitted.current.delete('preview'); },
  });
  const { source, latest, beginPublication, confirmPublication, acceptSave, matches } = useGuidanceSource(flow, pageHash, publications, candidate);
  const activeRead = useRef<GuidanceRead | undefined>(undefined);
  const pendingSaveRead = useRef<GuidanceRead | undefined>(undefined);
  const liveRead = (read?: GuidanceRead) => read && activeRead.current === read && read.source === latest.current && read.token === authority;
  const guidance = useMutation<DetectionGuidance, Error, GuidanceRead>({
    mutationFn: read => {
      requireAuthority(read.token);
      if (!liveRead(read)) throw new Error('Guidance source changed.');
      return api.get(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/flows/${encodeURIComponent(flow.flow_id)}/detection-guidance`);
    },
    onSuccess: (result, read) => {
      if (!liveRead(read) || !authorityCurrent(read.token) || !flow.external_ip ||
          result.flow_id !== flow.flow_id || result.candidate_ip !== flow.external_ip) return;
      const saved = publicationSummary(result.actual_publication);
      if (saved) confirmPublication(read.source, saved.observation, saved.publishedScore);
    },
    onSettled: () => {
      admitted.current.delete('guidance');
      const next = pendingSaveRead.current;
      pendingSaveRead.current = undefined;
      if (next) readGuidance(next.source, next.token);
    },
  });
  const readGuidance = (owner: GuidanceSource, token?: FlowAuthority) => {
    if (owner !== latest.current) return;
    admit('guidance', token, () => {
      beginPublication();
      activeRead.current = { source: owner, token };
      guidance.mutate(activeRead.current);
    });
  };
  const read = liveRead(guidance.variables) && (matches || (!flow.current_label && !flow.current_label_unresolved)) ? guidance.variables : undefined;
  const guidedReanalysis = useMutation<Job, Error, { read: GuidanceRead; settings: DetectionGuidance['recommended_reanalysis'] }>({
    mutationFn: ({ read, settings }) => {
      requireAuthority(read.token);
      if (!liveRead(read)) throw new Error('Guidance source changed.');
      return api.post(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/reanalyze`, {
        idempotency_key: idempotencyKey(),
        ...settings,
      });
    },
    onSuccess: (created, { read }) => { if (authorityCurrent(read.token)) navigate(`/analyses/${encodeURIComponent(created.id)}`); else setNotice('Source flow reanalysis created; source selection retired.'); },
    onSettled: () => { admitted.current.delete('reanalysis'); },
  });
  const [approval, setApproval] = useState('OFF');
  const ko = useReportLanguage() === 'ko';
  const notice = typeof savedNotice === 'string' ? savedNotice
    : `${ko ? '개발용 자료 버전' : 'Development revision'} · ${savedNotice.revision}`;
  const reviewer = captureAuthentication().user;
  const canApprove = !!reviewer?.active && !reviewer.must_change_password && confidence === 'CONFIRMED' && (verdict === 'C2' || verdict === 'BENIGN');
  const exact = verdict === 'C2' && !!flow.payload_hash && /^[0-9a-fA-F]{64}$/.test(flow.payload_hash);
  type Receipt = { label: FlowLabel; signature?: PayloadSignature | null };
  type Decision = { token?: FlowAuthority; body: { flow_id: string; verdict: FlowLabel['verdict']; note: string; development_review?: string; create_signature: boolean; confidence: string; signature_name?: string; signature_description: string } };
  const label = useMutation<Receipt, Error, Decision>({
    mutationFn: async ({ token, body }) => {
      requireAuthority(token);
      let reply: Receipt;
      try {
        reply = await api.post<Receipt>(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/flow-labels`, body);
      } catch (error) {
        const refused = error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408;
        if (!body.development_review || refused) throw error;
        throw new UnconfirmedApproval();
      }
      if (body.development_review) {
        const saved = reply?.label;
        const sample = saved?.development_sample;
        const snapshot = saved?.flow_snapshot;
        if (!reviewer || typeof saved?.id !== 'string' || !saved.id.trim() ||
          typeof saved.dataset_id !== 'string' || !saved.dataset_id.trim() ||
          saved.job_id !== flow.job_id || saved.flow_id !== body.flow_id ||
          (dataset !== undefined && saved.dataset_id !== dataset) || instant(saved.created_at) === undefined ||
          !snapshot || instant(snapshot.timestamp) === undefined || instant(snapshot.timestamp) !== instant(flow.timestamp) ||
          snapshot.sensor_id !== flow.sensor_id || snapshot.protocol !== flow.protocol || snapshot.direction !== flow.direction ||
          snapshot.service_port !== (flow.service_port ?? null) || snapshot.payload_hash !== (flow.payload_hash ?? undefined) ||
          saved.created_by !== `user:${reviewer.id}` || saved.review_source !== 'ACCOUNT' || saved.verdict !== body.verdict ||
          saved.note !== body.note || saved.confidence !== 'CONFIRMED' || reply.signature !== null ||
          sample?.schema !== 'flow-feedback-v1' || sample.split !== 'DEVELOPMENT' || sample.approval !== body.development_review ||
          typeof sample.revision !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revision) ||
          (sample.approval === 'LABEL' ? sample.signature !== null : sample.signature?.version !== 1 ||
            sample.signature.payload_hash !== flow.payload_hash || sample.signature.protocol !== flow.protocol ||
            sample.signature.direction !== flow.direction || sample.signature.service_port !== snapshot.service_port)) {
          throw new UnconfirmedApproval();
        }
      }
      return reply;
    },
    onSuccess: (result, { token, body }) => {
      if (captureAuthentication().epoch !== epoch) return;
      if (body.development_review) {
        const revision = result.label.development_sample?.revision;
        if (revision) setNotice({ revision });
      } else {
        setNotice(result.signature ? `C2 label and signature "${result.signature.name}" saved.` : `${result.label.verdict} label saved.`);
      }
      if (authorityCurrent(token)) {
        const saved = acceptSave(result.label);
        if (saved && result.label.verdict === 'C2') {
          if (admitted.current.has('guidance')) pendingSaveRead.current = { source: saved, token };
          else readGuidance(saved, token);
        }
      }
      setVerdict(undefined);
      setNote('');
      refreshFlowLabels(client, flow, result.label, epoch);
      client.invalidateQueries({ queryKey: ['payload-signatures'] });
    },
    onSettled: (result, error, { body }) => {
      admitted.current.delete('label');
      // An unconfirmed POST may have committed. Recheck history without replacing the draft's flow page.
      if (body.development_review && (result || error instanceof UnconfirmedApproval) && captureAuthentication().epoch === epoch) {
        const queryKey = ['development-history', flow.job_id, epoch];
        // Invalidation alone can reuse the first page request from before the save.
        void client.cancelQueries({ queryKey, type: 'active', predicate: query => query.state.fetchStatus !== 'idle' });
        void client.invalidateQueries({ queryKey });
      }
    },
  });
  const labelError = label.error instanceof UnconfirmedApproval
    ? (ko ? '저장 결과가 불명확합니다. 재시도 전에 판정 이력을 확인하세요.' : 'Save unconfirmed. Check the review history before retrying.')
    : label.error?.message;
  const pending = admitted.current.size > 0 || preview.isPending || guidance.isPending || label.isPending || guidedReanalysis.isPending;
  const dirty = Boolean(verdict || note);
  const pinned = pending || dirty || Boolean(preview.data || preview.error || (read && (guidance.data || guidance.error)) || label.error || guidedReanalysis.error || notice);
  if (retention) { retention.pinned = pinned; retention.pending = pending; }
  useEffect(() => { onRetentionChange?.(); }, [pinned, pending, onRetentionChange]);
  const releaseControl = onRelease && <button type="button" disabled={pending} onClick={() => { if (!pending) onRelease(); }}>{dirty ? 'Discard draft and release' : 'Acknowledge and release'} {flow.flow_id}</button>;
  const startReview = (nextVerdict: FlowLabel['verdict']) => {
    if (label.isPending || !authorityCurrent(authority)) return;
    label.reset();
    setNotice('');
    setApproval('OFF');
    setVerdict(nextVerdict);
    setCreateSignature(nextVerdict === 'C2' && flow.has_payload);
    if (nextVerdict === 'C2' && !signatureName) setSignatureName(`${flow.protocol} ${flow.external_ip ?? candidate?.candidate_ip ?? 'unknown'} payload`);
  };
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (label.isPending || !verdict || !note.trim() || !authorityCurrent(authority)) return;
    const approved = approval !== 'OFF';
    if (approved && (!canApprove || (approval === 'LABEL_AND_SIGNATURE' && !exact))) return;
    const activate = !approved && verdict === 'C2' && createSignature;
    const body = {
      flow_id: flow.flow_id, verdict, confidence, note,
      create_signature: activate, signature_name: activate ? signatureName : undefined,
      signature_description: activate ? note : '', ...(approved ? { development_review: approval } : {}),
    };
    admit('label', authority, () => label.mutate({ token: authority, body }));
  };
  if (!visible) return pinned ? <tr><td colSpan={8}>
    <small>{flow.job_id} · {flow.flow_id}{authority && !authority.current ? ' · Source selection retired; no new actions.' : ''}</small>
    {dirty && <p>Draft retained for {flow.flow_id}.</p>}
    {(preview.isPending || guidance.isPending) && <p role="status">{flow.flow_id} · Reading…</p>}
    {preview.error && <p role="alert">{preview.error.message}</p>}{read && guidance.error && <p role="alert">{guidance.error.message}</p>}
    {releaseControl}
    {(label.isPending || guidedReanalysis.isPending) && <p role="status">{flow.flow_id} · {label.isPending ? 'Saving…' : 'Creating reanalysis…'}</p>}
    {label.error && <p role="alert">{labelError}</p>}{guidedReanalysis.error && <p role="alert">{guidedReanalysis.error.message}</p>}{notice && <p role="status">{notice}</p>}
  </td></tr> : null;
  const current = flow.current_label_unresolved ? null : flow.current_label;
  const previousWrite = guidedReanalysis.variables && guidedReanalysis.variables.read !== read;
  const reanalyze = () => {
    if (!read || !liveRead(read) || !guidance.data) return;
    const settings = guidance.data.recommended_reanalysis;
    admit('reanalysis', authority, () => guidedReanalysis.mutate({ read, settings }));
  };
  const closeGuide = () => {
    if (!liveRead(read)) return;
    activeRead.current = undefined;
    guidance.reset();
  };
  return <Fragment>
    {releaseControl && <tr><td colSpan={8}>{releaseControl}</td></tr>}
    <tr className="flow-review-row">
      <td>{fmt(flow.timestamp)}<small>{flow.sensor_id ?? 'Unknown sensor'}</small></td>
      <td><code>{flow.direction}</code></td>
      <td><code>{flow.source_ip}:{flow.source_port ?? '–'}</code>{onInvestigate && <RoleControl minimum="ANALYST"><button type="button" className="secondary investigate-ip-button" aria-label={`Investigate source ${flow.source_ip}`} onClick={() => onInvestigate(flow.source_ip, 'source')}>출발 IP 조사 / Investigate source</button></RoleControl>}<small>→ {flow.destination_ip}:{flow.destination_port ?? '–'}</small>{onInvestigate && <RoleControl minimum="ANALYST"><button type="button" className="secondary investigate-ip-button" aria-label={`Investigate destination ${flow.destination_ip}`} onClick={() => onInvestigate(flow.destination_ip, 'destination')}>도착 IP 조사 / Investigate destination</button></RoleControl>}</td>
      <td>{flow.protocol}<small>External service {flow.service_port ?? 'unknown'}</small></td>
      <td>{(flow.packet_count ?? 0).toLocaleString()} packets<small>{formatBytes(flow.total_bytes)}</small></td>
      <td>{flow.has_payload ? <><span>{formatBytes(flow.payload_length)}</span><small>entropy {formatValue(flow.payload_entropy)} · printable {flow.payload_printable_ratio === undefined ? 'unknown' : `${Math.round(flow.payload_printable_ratio * 100)}%`}</small><small className="hash-value">SHA-256 {flow.payload_hash?.slice(0, 16)}… · SimHash {flow.payload_simhash ?? 'unavailable'}</small></> : <span className="muted">No payload</span>}</td>
      <td>{current ? <><span className={`badge ${current.verdict === 'C2' ? 'critical' : current.verdict === 'BENIGN' ? 'low' : 'muted'}`}>{current.verdict}</span><small>{current.confidence} · {fmt(current.created_at)}</small><small>{current.note}</small>{current.created_by && <small>{current.created_by} · {flow.flow_id}</small>}</> : <span className="muted">{flowLabelText(flow)}</span>}</td>
      <td><div className="row-actions"><button type="button" className="secondary" disabled={!flow.has_payload || preview.isPending} aria-label={`Preview payload ${flow.flow_id}`} onClick={() => admit('preview', authority, () => preview.mutate(authority))}>{preview.isPending ? 'Loading…' : 'Preview payload'}</button><RoleControl minimum="ANALYST"><button type="button" className="danger" disabled={label.isPending} aria-label={`Mark C2 ${flow.flow_id}`} onClick={() => startReview('C2')}>Mark C2</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="secondary" disabled={label.isPending} aria-label={`Mark benign ${flow.flow_id}`} onClick={() => startReview('BENIGN')}>Mark benign</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="secondary" disabled={label.isPending} aria-label={`Mark unknown ${flow.flow_id}`} onClick={() => startReview('UNKNOWN')}>Mark unknown</button></RoleControl>{matches && current?.verdict === 'C2' && <button type="button" className="secondary" disabled={guidance.isPending} aria-label={`탐지 조정 가이드 ${flow.flow_id}`} onClick={() => readGuidance(source, authority)}>{guidance.isPending ? '가이드 계산 중…' : '탐지 조정 가이드'}</button>}</div></td>
    </tr>
    {(preview.data || preview.error) && <tr className="expanded-row"><td colSpan={8}><section aria-label={`Payload preview ${flow.flow_id}`} className="payload-preview"><div className="header-actions"><div><strong>Explicit payload preview</strong><small>{preview.data ? `${preview.data.sample_bytes} of ${preview.data.payload_length ?? preview.data.sample_bytes} bytes${preview.data.truncated ? ' (truncated)' : ''}` : 'Preview unavailable'}</small></div><button type="button" className="secondary" onClick={() => preview.reset()}>Close preview</button></div>{preview.error ? <p role="alert" className="error-text">{preview.error.message}</p> : <><p><strong>ASCII</strong></p><pre>{preview.data?.payload_ascii}</pre><p><strong>Hex</strong></p><pre>{preview.data?.payload_hex}</pre></>}</section></td></tr>}
    {verdict && <tr className="expanded-row"><td colSpan={8}><RoleControl minimum="ANALYST"><form className="flow-review-form flow-label-form" onSubmit={submit}><h3>Record {verdict} verdict</h3><div className="grid"><label>Confidence<select value={confidence} disabled={label.isPending} onChange={event => { setApproval('OFF'); setConfidence(event.target.value as typeof confidence); }}><option>CONFIRMED</option><option>HIGH</option><option>MEDIUM</option></select></label><label>Analyst note<textarea value={note} disabled={label.isPending} onChange={event => { setApproval('OFF'); setNote(event.target.value); }} maxLength={5000} rows={3} required /></label></div>{verdict === 'C2' && <fieldset><legend>Future detection</legend><label className="check"><input type="checkbox" checked={createSignature} onChange={event => setCreateSignature(event.target.checked)} disabled={!flow.has_payload || label.isPending || approval !== 'OFF'} />Create payload signature</label>{createSignature && <label>Signature name<input value={signatureName} onChange={event => setSignatureName(event.target.value)} maxLength={200} required /></label>}<p className="muted">Exact payload matches alert at high confidence. Structural matches remain monitor-only and keep protocol, direction, and service-port guards.</p></fieldset>}
      <DevelopmentApproval verdict={verdict} canApprove={canApprove} signature={exact} pending={label.isPending} value={approval} onChange={choice => { setApproval(choice); if (choice !== 'OFF') setCreateSignature(false); }}/>
      {label.error && <p role="alert" className="error-text">{labelError}</p>}<div className="actions"><button disabled={label.isPending || !note.trim()}>{label.isPending ? 'Saving…' : `Save ${verdict} label`}</button><button type="button" className="secondary" disabled={label.isPending} onClick={() => { setApproval('OFF'); setVerdict(undefined); }}>Cancel</button></div></form></RoleControl></td></tr>}
    {read && (guidance.data || guidance.error) && <tr className="expanded-row"><td colSpan={8}><DetectionGuidancePanel flow={flow} guidance={guidance.data} error={guidance.error} reanalyzing={guidedReanalysis.isPending} reanalysisError={previousWrite ? null : guidedReanalysis.error} onReanalyze={reanalyze} onClose={closeGuide} /></td></tr>}
    {previousWrite && (guidedReanalysis.isPending || guidedReanalysis.error) && <tr><td colSpan={8}>
      {guidedReanalysis.isPending ? <p role="status">{flow.flow_id} · Creating reanalysis…</p> : <p role="alert">{guidedReanalysis.error?.message}</p>}
    </td></tr>}
    {notice && <tr className="expanded-row"><td colSpan={8}><p role="status">{notice}</p></td></tr>}
  </Fragment>;
}

const englishReasons = new Map([
  ['BELOW_MINIMUM', 'Below the minimum score'], ['TOP_N_CAP', 'Outside the candidate limit'],
  ['POLICY_FILTERED', 'Excluded by the original policy'], ['NO_POST_GATE_EVIDENCE', 'No evidence after eligibility checks'],
  ['UNKNOWN', 'Not recorded'],
]);
const nonPublicationReasons = new Map([
  ['BELOW_MINIMUM', '최소 후보 점수 미달'],
  ['TOP_N_CAP', '상위 후보 수 제한'],
  ['POLICY_FILTERED', '당시 정책으로 제외'],
  ['NO_POST_GATE_EVIDENCE', '탐지 조건 통과 후 남은 근거 없음'],
  ['UNKNOWN', '확인 불가'],
]);

// Only saved IP facts can explain publication. Rescoring belongs below this summary.
function publicationSummary(value: unknown, ko = true) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return;
  const { scope, status, reason, retention, score, ...extra } = value as Record<string, unknown>;
  if (Object.keys(extra).length) return;
  if (scope !== 'IP' || typeof status !== 'string' || typeof reason !== 'string' || typeof retention !== 'string') return;
  if (score !== null && (typeof score !== 'number' || !Number.isInteger(score) || score < 0 || score > 100)) return;
  // An absent or invalid summary has the same fallback presentation but is
  // not a producer observation of uncertainty. Compare only validated fields.
  const observation = {
    known: status !== 'UNKNOWN', identity: JSON.stringify([status, reason, retention, score]),
    retained: retention === 'UNKNOWN' ? undefined : retention === 'RETAINED',
  };
  if (status === 'UNKNOWN' && reason === 'UNKNOWN' && retention === 'UNKNOWN' && score === null) return { observation };
  const original = ko ? (score === null ? '당시 점수 확인 불가' : `당시 점수 ${score}점`)
    : (score === null ? 'Original score unknown' : `Original score ${score}`);
  if (status === 'NOT_PUBLISHED' && retention === 'NOT_RETAINED') {
    const why = (ko ? nonPublicationReasons : englishReasons).get(reason);
    const scored = reason === 'TOP_N_CAP' || reason === 'BELOW_MINIMUM';
    if (!why || scored !== (score !== null)) return;
    if (!ko) return { observation, outcome: 'Not published', detail: `${why} · ${scored ? `${original} · ` : ''}Not retained` };
    return { observation, outcome: '미게시', detail: `사유: ${why} · ${scored ? `${original} · ` : ''}현재 미보존` };
  }
  const c2 = status === 'C2' && reason === 'PUBLISHED';
  const communication = status === 'COMMUNICATION_STATUS' && reason === 'COMMUNICATION_STATUS' && (score === null || score === 0);
  if (!c2 && !communication) return;
  const retained = retention === 'RETAINED' ? '현재 보존 중' : retention === 'EXCLUDED' ? '게시 후 제외' : retention === 'NOT_RETAINED' ? '게시 후 미보존' : null;
  if (retained && !ko) {
    const state = retention === 'RETAINED' ? 'Currently retained' : retention === 'EXCLUDED' ? 'Excluded after publication' : 'No longer retained';
    return { observation, outcome: c2 ? 'Published as a C2 candidate' : 'Communication status only', detail: `${original} · ${state}`, publishedScore: score };
  }
  if (retained) return { observation, outcome: c2 ? 'C2 후보로 게시' : '통신 상태 후보로 게시', detail: `${original} · ${retained}`, publishedScore: score };
}

function recordedSettings(value: unknown, threshold: number, ko: boolean) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return;
  const { version, minimum_candidate_score: minimum, limit, single_host_detection_enabled: host, target_ip: target, ...extra } = value as Record<string, unknown>;
  if (Object.keys(extra).length || (version !== 'service-v1' && version !== 'legacy') ||
    typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 10000 ||
    minimum !== threshold || !Number.isInteger(threshold) || threshold < 0 || threshold > 100 ||
    (host !== null && typeof host !== 'boolean') ||
    (target !== null && (typeof target !== 'string' || !/^[a-fA-F0-9:.]{1,45}$/.test(target)))) return;
  return ko
    ? `당시 설정 · ${version} · 최소 점수 ${minimum} · 후보 한도 ${limit} · 단일 호스트 ${host === null ? '미기록' : host ? '사용' : '미사용'} · 대상 IP ${target ?? '제한 없음'}`
    : `Saved policy · ${version} · Minimum score ${minimum} · Limit ${limit} · Single host ${host === null ? 'not recorded' : host ? 'on' : 'off'} · Target IP ${target ?? 'unrestricted'}`;
}

function DetectionGuidancePanel({ flow, guidance, error, reanalyzing, reanalysisError, onReanalyze, onClose }: { flow: FlowRecordReview; guidance?: DetectionGuidance; error?: Error | null; reanalyzing: boolean; reanalysisError?: Error | null; onReanalyze: () => void; onClose: () => void }) {
  const ko = useReportLanguage() === 'ko';
  const headingId = `detection-guidance-${flow.flow_id}`;
  const noEvidence = guidance?.rescore_candidate_present === false;
  const saved = flow.external_ip && guidance?.flow_id === flow.flow_id && guidance.candidate_ip === flow.external_ip
    ? publicationSummary(guidance.actual_publication, ko) : undefined;
  return <section className="detection-guidance" aria-labelledby={headingId}>
    <div className="header-actions"><h3 id={headingId}>탐지 조정 가이드</h3><button type="button" className="secondary" onClick={onClose}>가이드 닫기</button></div>
    {error ? <p role="alert" className="error-text">{error.message}</p> : guidance && <>
      <div className="guidance-score">
        <h4>IP {flow.external_ip} · {ko ? '실제 게시 결과' : 'Actual publication'}: {saved?.outcome ?? (ko ? '확인 불가' : 'Unknown')}</h4>
        <span>{saved?.detail ?? (ko ? '사유와 보존 상태를 확인할 수 없습니다.' : 'Reason and retention unknown.')}</span>
        <p>{recordedSettings(saved?.observation.known ? guidance.publication_policy : undefined, guidance.minimum_candidate_score, ko)
          ?? (ko ? '당시 설정 확인 불가' : 'Saved policy unverified')}</p>
      </div>
      <p className="muted">{ko ? 'IP 단위의 게시 결과이며 이 Flow나 서비스의 C2 판정이 아닙니다.' : 'IP-level publication, not a verdict on this flow or service. The following rescore is hypothetical.'}</p>
      <div className="guidance-score">
        {noEvidence ? <h4>모의 재평가 · 근거 없음</h4> : <>
          <h4>모의 재평가 · {guidance.suppressed_by_policy ? '정책으로 억제됨' : guidance.initially_detected ? '점수 기준 충족' : '점수 기준 미충족'}</h4>
          <span>현재 {guidance.current_score}점 · 후보 기준 {guidance.minimum_candidate_score}점{guidance.score_gap > 0 && ` · ${guidance.score_gap}점 부족`}</span>
        </>}
      </div>
      <h4>모의 재평가에서 성립한 탐지 조건</h4>
      {guidance.conditions.length ? <div className="guidance-grid">{guidance.conditions.map(condition => <article key={`${condition.detector}-${condition.evidence_type}`}><strong title={condition.evidence_type}>{evidenceLabel(condition.evidence_type)}</strong><small title={condition.detector}>{detectorLabel(condition.detector)}</small><span>기본 +{condition.contribution} · 적용 +{condition.weighted_contribution}</span><p>{condition.description}</p><div className="evidence-metrics">{Object.entries(condition.metrics).map(([key, value]) => <span key={key} title={key}><b>{metricLabel(key)}</b><span className="metric-output"><MetricValue name={key} value={value}/></span></span>)}</div></article>)}</div> : <p className="muted">모의 재평가에서 이 외부 IP에 대한 탐지 근거가 생성되지 않았습니다.</p>}
      <h4>모의 점수 조정 내역</h4>
      {guidance.adjustments.length ? <ul className="adjustments">{guidance.adjustments.map((adjustment, index) => <li key={`${adjustment.kind}-${index}`}><strong className={adjustment.points < 0 ? 'critical' : 'low'}>{adjustment.points > 0 ? '+' : ''}{adjustment.points}</strong><span>{adjustmentLabel(adjustment.kind)} · {adjustment.explanation}</span></li>)}</ul> : <p className="muted">적용된 감점이나 추가 조정이 없습니다.</p>}
      <h4>모의 재평가에 따른 권장 변경</h4>
      {guidance.recommendations.length ? <div className="guidance-recommendations">{guidance.recommendations.map((recommendation, index) => <article key={recommendation.id ?? `${recommendation.kind}-${recommendation.detector ?? index}`}><div className="header-actions"><strong>{recommendation.detector ? detectorLabel(recommendation.detector) : '탐지 정책 검토'}</strong><span className={`badge ${recommendation.risk === 'HIGH' ? 'critical' : 'medium'}`}>오탐 위험 {recommendation.risk}</span></div><p>{recommendation.rationale}</p>{!noEvidence && <small>예상 {recommendation.projected_score}점 · +{recommendation.score_gain}점</small>}<small>{recommendation.risk_note}</small></article>)}</div> : <p className="muted">모의 재평가에 따른 권장 변경이 없습니다.</p>}
      {guidance.warnings.map(warning => <p className="guidance-warning" key={warning}>주의: {warning}</p>)}
      <div className="guidance-actions"><RoleControl minimum="ANALYST"><button type="button" disabled={reanalyzing || !guidance.recommendations.some(item => item.kind === 'DETECTOR_WEIGHT' || item.kind === 'MINIMUM_SCORE')} onClick={onReanalyze}>{reanalyzing ? '재분석 생성 중…' : '추천 설정으로 재분석'}</button></RoleControl>{reanalysisError && <p role="alert" className="error-text">{reanalysisError.message}</p>}</div>
    </>}
  </section>;
}
