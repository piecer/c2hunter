import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, ApiError } from './api';
import { candidateQuery } from './publicationObservations';
import type { AIRun } from './analysis';
import { candidateEvidence, candidateHosts, candidateSensors, type Candidate, type CandidateVerdict, type Evidence, type ThreatIntelligence } from './candidate';
import AsyncState from './AsyncState';
import { items, numbers, strings, type List } from './listData';
import { fmt, formatBytes, formatValue, humanize, pcapDownloadNotice } from './viewFormatting';
import { captureAuthentication, currentAuthentication } from './authentication';
import RoleControl from './RoleControl';
import type { AIAssessment } from './C2AssessmentDetails';
import { StructuredValue } from './AnalysisConfiguration';
import { runPcapExportLifecycle } from './pcapExportLifecycle';
import ResultDetailPanel, { CandidateDeleteConfirmation } from './ResultDetailPanel';
import { useCandidateDetailSelection } from './useCandidateDetailSelection';
import { FlowReviewPanel } from './FlowReview';
import { CandidateWorkflowBadge, CandidateThreatIntel } from './CandidateStatus';
import CandidateEvidenceSummary, { EvidenceWarning } from './CandidateEvidenceSummary';
import ReportLanguageScope, { ReportLanguageSelector } from './ReportLanguage';
import { useReportLanguage, type ReportLanguage } from './reportLanguageContext';
import { adjustmentLabel, detectorLabel, evidenceLabel, metricLabel } from './detectionLabels';
import MetricValue from './MetricValue';
import MiniChart from './MiniChart';
import { idempotencyKey } from './idempotencyKey';

const threatIntelStatusLabel = (threatIntel: ThreatIntelligence, language: ReportLanguage = 'ko') => {
  if (language === 'en') {
    const prefix = threatIntel.origin === 'AUTO' ? 'Automatic TI lookup' : threatIntel.origin === 'MANUAL' ? 'Manual TI lookup' : 'TI lookup';
    return `${prefix}: ${threatIntel.status ? humanize(threatIntel.status.toLowerCase()) : 'Status not reported'}`;
  }
  const prefix = threatIntel.origin === 'AUTO' ? '자동 조회' : threatIntel.origin === 'MANUAL' ? '수동 조회' : 'TI 조회';
  if (threatIntel.status === 'PENDING') return `${prefix} 중`;
  if (threatIntel.status === 'PARTIAL') return `${prefix} 부분 완료`;
  if (threatIntel.status === 'FAILED') return `${prefix} 실패`;
  return `${prefix} ${threatIntel.status === 'COMPLETED' ? '완료' : '상태 미기록'}`;
};

const isCompactEvidenceMetric = (value: unknown) => {
  if (value === null || typeof value !== 'object') return true;
  return Array.isArray(value)
    && value.length <= 3
    && value.every(item => item === null || typeof item !== 'object');
};

function EvidenceMetric({ name, value }: { name: string; value: unknown }) {
  return <span title={name}><b>{metricLabel(name)}</b><span className="metric-output"><MetricValue name={name} value={value}/></span></span>;
}

function EvidenceMetricDetail({ name, value }: { name: string; value: unknown }) {
  const [page, setPage] = useState(0);
  const values = Array.isArray(value) ? value : [value];
  return <div className="metric-detail"><h3>{metricLabel(name)}</h3><code>{name}</code>
    {values.slice(page * 20, (page + 1) * 20).map((item, index) => <div key={index}>{typeof item === 'object' && item !== null && (Array.isArray(item) || Object.keys(item).length > 20 || Object.values(item).some(child => child !== null && typeof child === 'object')) ? <pre>{JSON.stringify(item, null, 2)}</pre> : <StructuredValue value={item} field={name}/>}</div>)}
    {Array.isArray(value) && <div className="pagination"><span>Values {values.length ? page * 20 + 1 : 0}–{Math.min((page + 1) * 20, values.length)} of {values.length}</span><button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous metric values</button><button type="button" disabled={(page + 1) * 20 >= values.length} onClick={() => setPage(page + 1)}>Next metric values</button></div>}
  </div>;
}

function EvidenceMetrics({ metrics }: { metrics: Record<string, unknown> }) {
  const [open, setOpen] = useState(false);
  const [selectedMetric, setSelectedMetric] = useState('');
  const entries = Object.entries(metrics);
  const summary = entries.filter(([, value]) => isCompactEvidenceMetric(value)).slice(0, 4);
  const summaryKeys = new Set(summary.map(([name]) => name));
  const details = entries.filter(([name]) => !summaryKeys.has(name));
  return <div className="evidence-metrics">
    {summary.map(([name, value]) => <EvidenceMetric key={name} name={name} value={value}/>) }
    {details.length > 0 && <details className="evidence-metric-details" onToggle={event => setOpen(event.currentTarget.open)}>
      <summary>상세 지표 {details.length}개 더 보기</summary>
      {open && <div className="evidence-metrics-expanded">
        <label>상세 지표 선택<select value={details.some(([name]) => name === selectedMetric) ? selectedMetric : details[0][0]} onChange={event => setSelectedMetric(event.target.value)}>{details.map(([name]) => <option key={name} value={name}>{metricLabel(name)} · {name}</option>)}</select></label>
        {details.filter(([name], index) => details.some(([key]) => key === selectedMetric) ? name === selectedMetric : index === 0).map(([name, value]) => <EvidenceMetricDetail key={name} name={name} value={value}/>)}
      </div>}
    </details>}
  </div>;
}

function CandidateEnrichmentPanel({ candidate, onUpdated, visible = true }: { candidate: Candidate; onUpdated: () => Promise<unknown>; visible?: boolean }) {
  const [verdict, setVerdict] = useState<CandidateVerdict['verdict']>('UNDER_REVIEW');
  const [confidence, setConfidence] = useState<CandidateVerdict['confidence']>('MEDIUM');
  const [note, setNote] = useState('');
  const [actionNote, setActionNote] = useState('');
  const [eventId, setEventId] = useState('');
  const [notice, setNotice] = useState('');
  const verdictMutation = useMutation({
    mutationFn: () => api.post(`/candidates/${encodeURIComponent(candidate.id)}/verdicts`, { verdict, confidence, note: note.trim() }),
    onSuccess: async () => {
      setNotice('Candidate verdict recorded');
      setNote('');
      await onUpdated();
    },
  });
  const actionMutation = useMutation({
    mutationFn: (status: 'IN_PROGRESS' | 'COMPLETED') => api.post(`/candidates/${encodeURIComponent(candidate.id)}/actions`, { status, note: actionNote.trim() }),
    onSuccess: async () => {
      setNotice('후속 대응 조치 상태가 저장되었습니다');
      setActionNote('');
      await onUpdated();
    },
  });
  const threatIntelMutation = useMutation({
    mutationFn: () => api.post(`/candidates/${encodeURIComponent(candidate.id)}/threat-intelligence/lookups`, {}),
    onSuccess: async () => {
      setNotice('Threat intelligence lookup completed');
      await onUpdated();
    },
  });
  const mispMutation = useMutation({
    mutationFn: () => api.post(
      `/candidates/${encodeURIComponent(candidate.id)}/misp-exports`,
      eventId.trim() ? { event_id: eventId.trim() } : {},
    ),
    onSuccess: async () => {
      setNotice('MISP ip-src attribute exported');
      await onUpdated();
    },
  });
  const threatIntel = candidate.threat_intelligence;
  const verdictHistory = candidate.verdict_history ?? [];
  const actionHistory = candidate.action_history ?? [];
  const mispExports = candidate.misp_exports ?? [];
  const errors = [verdictMutation.error, actionMutation.error, threatIntelMutation.error, mispMutation.error].filter(Boolean) as Error[];
  const currentVerdict = typeof candidate.current_verdict?.verdict === 'string' ? candidate.current_verdict.verdict : '';
  const currentVerdictLabel = currentVerdict === 'CONFIRMED_C2' ? '확정 C2' : currentVerdict === 'FALSE_POSITIVE' ? '오탐' : '검토 중';
  if (!visible) return <div aria-label="Candidate validation status">
    {[verdictMutation, actionMutation, threatIntelMutation, mispMutation].some(mutation => mutation.isPending) && <p role="status">Candidate validation operation pending…</p>}
    {errors.length > 0 && <p role="alert" className="error-text">{errors.map(error => error.message).join(', ')}</p>}
    {notice && <p role="status">{notice}</p>}
  </div>;
  return <section className="panel compact candidate-enrichment" aria-labelledby="candidate-validation-title">
    <div className="section-heading"><div><p className="eyebrow">ANALYST WORKFLOW</p><h2 id="candidate-validation-title">판정 및 외부 검증</h2></div>{currentVerdict && <span className={`badge verdict-${currentVerdict.toLowerCase()}`}>{currentVerdictLabel}</span>}</div>
    <div className="grid compact">
      <RoleControl minimum="ANALYST"><form className="subpanel" onSubmit={event => { event.preventDefault(); verdictMutation.mutate(); }}>
        <h3>Analyst verdict</h3>
        <label>Candidate verdict<select value={verdict} onChange={event => setVerdict(event.target.value as CandidateVerdict['verdict'])}><option value="UNDER_REVIEW">Under review</option><option value="CONFIRMED_C2">Confirmed C2</option><option value="FALSE_POSITIVE">False positive</option></select></label>
        <label>Verdict confidence<select value={confidence} onChange={event => setConfidence(event.target.value as CandidateVerdict['confidence'])}><option value="LOW">Low</option><option value="MEDIUM">Medium</option><option value="HIGH">High</option><option value="CONFIRMED">Confirmed</option></select></label>
        <label>Verdict note<textarea required minLength={1} maxLength={2000} value={note} onChange={event => setNote(event.target.value)} placeholder="Record the evidence supporting this verdict" /></label>
        <RoleControl minimum="ANALYST"><button disabled={!note.trim() || verdictMutation.isPending}>{verdictMutation.isPending ? '저장 중…' : '판정 저장'}</button></RoleControl>
      </form></RoleControl>
      <div className="subpanel">
        <div className="section-heading"><div><h3>외부 위협 인텔리전스</h3>{threatIntel && <span className={`workflow-badge ti-${(threatIntel.status ?? 'COMPLETED').toLowerCase()}`}>{threatIntelStatusLabel(threatIntel)}</span>}</div><RoleControl minimum="ANALYST"><button className="secondary" disabled={threatIntelMutation.isPending} onClick={() => threatIntelMutation.mutate()}>{threatIntelMutation.isPending ? '조회 중…' : '외부 TI 다시 조회'}</button></RoleControl></div>
        <p className="analyst-guardrail">외부 평판은 판단 근거이며 자동 확정하지 않습니다. 네트워크 행위 근거와 함께 분석가가 Confirm 여부를 결정하세요.</p>
        {!threatIntel && <p className="muted">구성된 VirusTotal, AbuseIPDB, MISP를 후보 생성 직후 자동 조회합니다.</p>}
        {threatIntel && <><p className="muted">{threatIntel.status === 'PENDING' ? `조회 요청 ${fmt(threatIntel.fetched_at)}` : `최근 조회 ${fmt(threatIntel.fetched_at)}`}</p><div className="ti-grid">{Object.entries(threatIntel.providers).map(([provider, result]) => <article key={provider} className="ti-card"><strong>{provider === 'virustotal' ? 'VirusTotal' : provider === 'abuseipdb' ? 'AbuseIPDB' : provider === 'misp' ? 'MISP' : provider}</strong>{result.status === 'PENDING' ? <p className="muted">조회 대기 중</p> : result.status === 'NOT_CONFIGURED' ? <p className="muted">Provider 설정 없음</p> : result.status !== 'OK' ? <p className="error-text">{result.error ?? 'Provider lookup failed'}{result.retry_after && ` · Retry-After ${result.retry_after}s`}</p> : provider === 'virustotal' ? <dl><dt>악성</dt><dd>악성 {result.malicious ?? '기록 없음'}</dd><dt>의심</dt><dd>{result.suspicious ?? '기록 없음'}</dd><dt>평판</dt><dd>{result.reputation ?? '기록 없음'}</dd></dl> : provider === 'abuseipdb' ? <dl><dt>Abuse 신뢰도</dt><dd>Abuse 신뢰도 {result.abuse_confidence_score ?? '기록 없음'}%</dd><dt>신고 수</dt><dd>{result.total_reports ?? '기록 없음'}</dd><dt>국가</dt><dd>{result.country_code ?? 'Unknown'}</dd></dl> : <dl><dt>일치 Attribute</dt><dd>최대 100건 중 {result.attribute_count ?? '기록 없음'}개</dd><dt>이벤트</dt><dd>MISP 이벤트 {result.event_count ?? '기록 없음'}개</dd><dt>Event ID</dt><dd>{result.matches?.map(match => match.event_id).filter(Boolean).join(', ') || '없음'}</dd></dl>}</article>)}</div></>}
      </div>
    </div>
    {currentVerdict === 'CONFIRMED_C2' && <section className="subpanel candidate-action-panel" aria-labelledby="candidate-action-title">
      <div className="section-heading"><div><h3 id="candidate-action-title">후속 대응 조치</h3><p className="muted">판정은 확정 C2로 보존하고 실제 차단·격리 결과를 별도로 기록합니다.</p></div><CandidateWorkflowBadge candidate={candidate} /></div>
      {candidate.action_status !== 'COMPLETED' && <><label>조치 내용<textarea required minLength={1} maxLength={5000} value={actionNote} onChange={event => setActionNote(event.target.value)} placeholder="격리, 차단, 티켓 처리 등 실제 대응 내용을 기록하세요" /></label><div className="row-actions">{candidate.action_status !== 'IN_PROGRESS' && <RoleControl minimum="ANALYST"><button type="button" className="secondary" disabled={!actionNote.trim() || actionMutation.isPending} onClick={() => actionMutation.mutate('IN_PROGRESS')}>조치 시작</button></RoleControl>}<RoleControl minimum="ANALYST"><button type="button" disabled={!actionNote.trim() || actionMutation.isPending} onClick={() => actionMutation.mutate('COMPLETED')}>조치 완료</button></RoleControl></div></>}
      {candidate.current_action?.completed_at && <p className="muted">완료 시각 {fmt(candidate.current_action.completed_at)} · {candidate.current_action.created_by}</p>}
      <h4>조치 이력</h4>
      {actionHistory.length === 0 ? <p className="muted">기록된 후속 조치가 없습니다.</p> : <ul className="history-list">{[...actionHistory].reverse().map(item => <li key={item.id}><strong>{item.status === 'PENDING' ? '조치 필요' : item.status === 'IN_PROGRESS' ? '조치 중' : '조치 완료'}</strong><span>{fmt(item.created_at)} · {item.created_by}</span><p>{item.note}</p></li>)}</ul>}
    </section>}
    <div className="grid compact">
      <RoleControl minimum="ADMIN"><form className="subpanel" onSubmit={event => { event.preventDefault(); mispMutation.mutate(); }}>
        <h3>MISP event integration</h3>
        <p className="muted">Only analyst-confirmed C2 candidates can be exported as an <code>ip-src</code> attribute by an administrator. Repeated exports to the same event are deduplicated.</p>
        <label>MISP event ID<input maxLength={100} pattern="[A-Za-z0-9-]+" value={eventId} onChange={event => setEventId(event.target.value)} placeholder="서버 기본 Event 사용" /></label>
        <RoleControl minimum="ADMIN"><button disabled={currentVerdict !== 'CONFIRMED_C2' || mispMutation.isPending}>{mispMutation.isPending ? '전송 중…' : 'MISP로 전송'}</button></RoleControl>
        {currentVerdict !== 'CONFIRMED_C2' && <p className="muted">Record a Confirmed C2 verdict before exporting.</p>}
      </form></RoleControl>
      <div className="subpanel"><h3>Decision and export history</h3>{verdictHistory.length === 0 && mispExports.length === 0 ? <p className="muted">No analyst decisions or MISP exports have been recorded.</p> : <ul className="history-list">{[...verdictHistory].reverse().map(item => <li key={item.id ?? `${String(item.verdict)}-${item.created_at}`}><strong>{typeof item.verdict === 'string' ? item.verdict.replace(/_/g, ' ') : 'Invalid verdict data'}</strong><span>{item.confidence} · {fmt(item.created_at)} · {item.created_by}</span><p>{item.note}</p></li>)}{[...mispExports].reverse().map(item => <li key={item.id ?? `${item.event_id}-${item.created_at}`}><strong>MISP {item.status}</strong><span>Event {item.event_id} · {fmt(item.created_at)} · {item.created_by}</span>{item.error && <p className="error-text">{item.error}</p>}</li>)}</ul>}</div>
    </div>
    {errors.length > 0 && <p role="alert" className="error-text">{errors.map(error => error.message).join(', ')}</p>}
    {notice && <p role="status">{notice}</p>}
  </section>;
}

function CandidateAIAnalysis({ candidate, visible = true }: { candidate: Candidate; visible?: boolean }) {
  const runs = useQuery<List<AIRun>, Error>({
    queryKey: ['ai-runs', candidate.job_id],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(candidate.job_id ?? '')}/ai-runs`),
    enabled: visible && Boolean(candidate.job_id),
  });
  const latestRun = items(runs.data)[0];
  const assessments = useQuery<List<AIAssessment>, Error>({
    queryKey: ['ai-assessments', latestRun?.id],
    queryFn: () => api.get(`/ai-runs/${encodeURIComponent(latestRun?.id ?? '')}/assessments`),
    enabled: visible && Boolean(latestRun?.id),
  });
  const assessment = items(assessments.data).find(item => item.candidate_id === candidate.id);
  const error = runs.error ?? assessments.error;
  if (!visible) return error ? <p role="alert">AI 판정을 조회할 수 없습니다. {error.message}</p> : null;
  return <section className="panel compact" aria-labelledby="candidate-ai-analysis-heading">
    <div className="section-heading"><div><p className="eyebrow">LATEST VALIDATED RUN</p><h2 id="candidate-ai-analysis-heading">AI C2 판정</h2></div>{latestRun && <span className={`badge ${latestRun.status === 'COMPLETED' ? 'low' : 'medium'}`}>{latestRun.status}</span>}</div>
    {(runs.isLoading || assessments.isLoading) && <p className="muted">AI 판정을 불러오는 중…</p>}
    {error && <p role="alert">AI 판정을 조회할 수 없습니다. {error.message}</p>}
    {!latestRun && !runs.isLoading && !error && <p className="muted">저장된 AI 판정이 없습니다. AI 미평가는 정상 판정이 아닙니다.</p>}
    {assessment && <article className="ai-assessment-card"><div className="header-actions"><strong>{assessment.assessment.candidate.verdict}</strong><span>신뢰도 {Math.round(assessment.assessment.candidate.confidence * 100)}%</span></div><p>{assessment.assessment.candidate.summary_ko}</p>{assessment.assessment.supporting_factors.map(factor => <div className="ai-factor" key={`${assessment.id}-${factor.title}`}><strong>{factor.title}</strong><p>{factor.explanation}</p><div className="config-tags">{factor.evidence_ids.map(evidenceId => <code className="config-tag" key={evidenceId}>{evidenceId}</code>)}</div></div>)}</article>}
    {!assessment && !assessments.isLoading && latestRun?.status === 'COMPLETED' && <p className="muted">최신 Run에 이 후보의 AI 판정이 없습니다.</p>}
  </section>;
}

function SelectedEvidence({ item }: { item: Evidence }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  return <section className="panel compact detection-evidence" lang={language}>
    <h2>{t('Detection evidence', '탐지 근거')}</h2>
    <article className="evidence detailed">
      <div className="evidence-heading">
        <strong title={item.type}>{t(humanize(item.type?.toLowerCase()), evidenceLabel(item.type))}</strong>
        <small title={item.detector}>{t(humanize(item.detector) || 'Unknown detector', detectorLabel(item.detector))}{item.version ? ` · v${item.version}` : ''}</small>
      </div>
      {typeof item.contribution === 'number' && Number.isFinite(item.contribution)
        ? <span className="evidence-score">{item.contribution > 0 ? '+' : ''}{formatValue(item.contribution)}</span>
        : <span className="candidate-score-missing">{t('Contribution not reported', '기여도 미기록')}</span>}
      <p>{item.description ?? t('No evidence description recorded.', '기록된 탐지 근거 설명이 없습니다.')}</p>
      <dl>
        <dt>{t('Raw score', '원시 점수')}</dt><dd>{formatValue(item.raw_score)}</dd>
        {item.score !== undefined && <><dt>{t('Saved score', '저장 점수')}</dt><dd>{formatValue(item.score)}</dd></>}
        <dt>{t('Confidence', '신뢰도')}</dt><dd>{typeof item.confidence !== 'number' ? t('Not reported', '기록 없음') : `${Math.round(item.confidence * 100)}%`}</dd>
        <dt>{t('Observed', '관측 시각')}</dt><dd>{fmt(item.first_seen)} – {fmt(item.last_seen)}</dd>
        <dt>{t('Hosts', '호스트')}</dt><dd>{formatValue(item.hosts)}</dd>
        <dt>{t('Sensors', '센서')}</dt><dd>{formatValue(item.sensors)}</dd>
      </dl>
      {item.metrics && Object.keys(item.metrics).length > 0 && <EvidenceMetrics metrics={item.metrics}/>}
      {strings(item.warnings).map((warning, index) => <EvidenceWarning key={index} code={warning} showCode/>)}
    </article>
  </section>;
}

const evidencePageSize = 20;

function EvidencePicker({ evidence, selected, disabled, onSelect }: {
  evidence: Evidence[]; selected?: number; disabled: boolean; onSelect: (value: string, trigger: HTMLElement) => void;
}) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const selectedPage = Math.floor((selected ?? 0) / evidencePageSize);
  const [cursor, setCursor] = useState({ evidence, selected, page: selectedPage });
  const { page } = cursor;
  const setPage = (next: number) => setCursor({ evidence, selected, page: next });
  if (cursor.evidence !== evidence || cursor.selected !== selected) {
    // Follow deep links and Back, preserving the current page on ordinary close.
    setPage(cursor.evidence === evidence && selected === undefined ? page : selectedPage);
  }
  // The compact view already supports a direct jump to any of 30 retained rows.
  // For larger sets, page the same native selector without renumbering its values.
  const paged = evidence.length > 30;
  const start = paged ? page * evidencePageSize : 0;
  const end = paged ? Math.min(start + evidencePageSize, evidence.length) : evidence.length;
  const label = (item: Evidence, index: number) => `${t('Evidence', '근거')} ${index + 1} · ${t(humanize(item.type?.toLowerCase()), evidenceLabel(item.type))}`;
  return <>
    {!paged && evidence.slice(0, 3).map((item, index) => <button key={index} type="button" disabled={disabled}
      aria-expanded={selected === index} aria-controls="candidate-selected-detail"
      onClick={event => onSelect(`evidence-${index}`, event.currentTarget)}>{label(item, index)}</button>)}
    {paged && <div className="candidate-evidence-pages">
      <button type="button" disabled={disabled || !start} onClick={() => setPage(page - 1)}>{t('Previous evidence page', '이전 근거 페이지')}</button>
      <span role="status">{t('Evidence', '근거')} {start + 1}–{end} / {evidence.length}</span>
      <button type="button" disabled={disabled || end >= evidence.length} onClick={() => setPage(page + 1)}>{t('Next evidence page', '다음 근거 페이지')}</button>
    </div>}
    {evidence.length > 3 && <label className="candidate-evidence-selector">
      {t(`All ${evidence.length} items`, `전체 근거 ${evidence.length}개`)}
      <select aria-label="Evidence selection" aria-controls="candidate-selected-detail" disabled={disabled}
        value={selected !== undefined && selected >= start && selected < end ? selected : ''}
        onChange={event => { if (event.currentTarget.value !== '') onSelect(`evidence-${event.currentTarget.value}`, event.currentTarget); }}>
        <option value="">근거 선택 / Select evidence</option>
        {evidence.slice(start, end).map((item, index) => <option key={start + index} value={start + index}>{label(item, start + index)}</option>)}
      </select>
    </label>}
  </>;
}

export default function CandidateDetail() {
  const { id } = useParams();
  return <ReportLanguageScope showControl={false}><CandidateDetailOwner key={id} id={id} /></ReportLanguageScope>;
}

function CandidateDetailOwner({ id }: { id?: string }) {
  const client = useQueryClient();
  const language = useReportLanguage();
  const [identifierOpen, setIdentifierOpen] = useState(false);

  const returnFocus = useRef<HTMLElement | null>(null);
  const candidateAuthority = useRef({ current: true });
  useEffect(() => () => { candidateAuthority.current.current = false; }, []);
  const candidateAvailable = () => {
    const state = client.getQueryState<Candidate, Error>(['candidate', id]);
    return Boolean(state?.data && state.data.id === id && state.data.evidence === q.data?.evidence && state.data.job_id === q.data?.job_id && state.data.candidate_ip === q.data?.candidate_ip && !(state.error instanceof ApiError && [403, 404, 410].includes(state.error.status)));
  };
  const selectDetail = (value: string, trigger = document.activeElement as HTMLElement, resume = false) => {
    if (!candidateAvailable()) return;
    if (!candidateAuthority.current.current) candidateAuthority.current = { current: true };
    returnFocus.current = trigger;

    if (resume) detailNavigation.resume();
    else setSelection(value);
  };
  const navigate = useNavigate();
  const [notice, setNotice] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const exportGeneration = useRef(0);
  useEffect(() => () => { exportGeneration.current += 1; }, []);
  const q = useQuery<Candidate, Error>({
    queryKey: ['candidate', id],
    queryFn: candidateQuery(() => api.get<Candidate>(`/candidates/${encodeURIComponent(id ?? '')}`)),
    refetchInterval: query => query.state.data?.threat_intelligence?.status === 'PENDING' ? 1000 : false,
  });
  const mismatched = Boolean(q.data && q.data.id !== id);
  // A wrong-ID refresh retires presentation, not pending writes or retained drafts.
  // Never give a replacement candidate's data to the original operation owners.
  const [accepted, setAccepted] = useState<Candidate>();
  if (q.data && !mismatched && accepted !== q.data) setAccepted(q.data);
  const unavailable = mismatched || (q.error instanceof ApiError && [403, 404, 410].includes(q.error.status));
  const detailNavigation = useCandidateDetailSelection(mismatched ? undefined : q.data, unavailable, returnFocus);
  const { selection: requestedSelection, select: setSelection, evidenceInvalid, bucketPage, changeBucketPage: setBucketPage } = detailNavigation;
  if (unavailable || detailNavigation.retiredSelection) candidateAuthority.current.current = false;
  const authority = candidateAuthority.current;
  const selection = unavailable ? undefined : requestedSelection;

  const exportPcap = useMutation({
    mutationFn: async () => {
      const generation = ++exportGeneration.current;
      const exportAuthority = captureAuthentication();
      return runPcapExportLifecycle(
        { job_id: q.data?.job_id, candidate_id: id },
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
            setNotice(`Candidate PCAP ${value.status.toLowerCase()}${progress === undefined ? '' : ` (${progress}%)`}.`);
          },
        },
      );
    },
    onSuccess: created => setNotice(pcapDownloadNotice(created, 'candidate PCAP')),
  });
  const reanalyze = useMutation({ mutationFn: () => api.post(`/analysis-jobs/${encodeURIComponent(q.data?.job_id ?? '')}/reanalyze`, { idempotency_key: idempotencyKey() }), onSuccess: () => setNotice('Reanalysis created') });
  const addToAllowlist = useMutation({
    mutationFn: (body: unknown) => api.post('/allowlist', body),
    onSuccess: () => setNotice('Added to allowlist')
  });
  const deleteCandidate = useMutation({
    mutationFn: (token: { current: boolean }) => {
      if (!candidateAvailable()) token.current = false;
      if (!token.current) throw new Error('Candidate unavailable. Select the candidate again.');
      return api.delete(`/candidates/${encodeURIComponent(id ?? '')}`);
    },
    onSuccess: (_result, token) => {
      setConfirmDelete(false);
      if (token.current && candidateAvailable()) navigate('/candidates');
      else setNotice('Candidate deletion completed for the retired selection.');
    }
  });
  useEffect(() => {
    if (!unavailable && !detailNavigation.retiredSelection) return;
    if (!deleteCandidate.isPending) setConfirmDelete(false);
  }, [unavailable, detailNavigation.retiredSelection, deleteCandidate.isPending]);
  const mismatchAlert = <p role="alert" lang={language}>{language === 'ko'
    ? '선택한 후보와 저장된 결과가 일치하지 않습니다. 후보를 다시 선택하세요.'
    : 'The saved result does not match the selected candidate. Select the candidate again.'}</p>;
  const renderCandidate = (candidate: Candidate) => {
    const hosts = candidateHosts(candidate);
    const sensors = candidateSensors(candidate);
    const protocols = strings(candidate.protocols);
    const ports = numbers(candidate.ports);
    const domains = strings(candidate.domains);
    const evidence = candidateEvidence(candidate);
    const selectedIndex = !evidenceInvalid && selection?.startsWith('evidence-') ? Number(selection.slice(9)) : undefined;
    const adjustments = Array.isArray(candidate.adjustments) ? candidate.adjustments : [];
    const buckets = Array.isArray(candidate.traffic_buckets) ? candidate.traffic_buckets : [];
    const traffic = numbers(candidate.traffic_series).length ? numbers(candidate.traffic_series) : buckets.map(bucket => bucket.packets);
    const freshnessAlert = q.error && <p role="alert" className="warning">{unavailable ? 'Candidate unavailable; retained summary is historical.' : 'Candidate refresh failed; retained result may be stale.'} {q.error.message} <button type="button" onClick={() => q.refetch()}>Retry candidate</button></p>;
    return <div className="candidate-result">
      {mismatched ? mismatchAlert : <>
      {!selection && freshnessAlert}
      <header className="header-actions"><div><p className="eyebrow">CANDIDATE DETAIL</p><h1>{candidate.candidate_ip}</h1><details className="candidate-identifier" open={identifierOpen} onToggle={event => setIdentifierOpen(event.currentTarget.open)}><summary>Candidate identifier</summary>{identifierOpen && <p className="record-id">Candidate {candidate.id}</p>}</details></div><div className="c2-header-actions">{candidate.job_id && <Link to={`/analyses/${encodeURIComponent(candidate.job_id ?? '')}`}>View source analysis</Link>}<ReportLanguageSelector/></div></header>
      <CandidateEvidenceSummary candidate={candidate}>
        {(candidate.ti_assessment || !candidate.threat_intelligence) && <CandidateThreatIntel assessment={candidate.ti_assessment}/>}
        {candidate.threat_intelligence && <p>{threatIntelStatusLabel(candidate.threat_intelligence, language)}</p>}
      </CandidateEvidenceSummary>
      <nav className="candidate-navigation" aria-label="Candidate detail selection" tabIndex={-1}>
        {detailNavigation.deferredSelection && <button type="button" onClick={event => selectDetail(detailNavigation.deferredSelection!, event.currentTarget, true)}>Open requested detail</button>}
        <EvidencePicker key={JSON.stringify([candidate.job_id, candidate.candidate_ip])} evidence={evidence} selected={selectedIndex} disabled={unavailable} onSelect={selectDetail}/>
        {['Traffic buckets', 'Network context', 'AI assessment', '판정 및 외부 검증', 'Flow review', '점수 조정 및 작업', 'Raw candidate'].map(label => <button type="button" key={label} disabled={unavailable} aria-expanded={selection === label} aria-controls="candidate-selected-detail" onClick={() => selectDetail(label)}>{label}</button>)}
      </nav>
      <section className="panel compact"><h2>Traffic over time</h2>{traffic.length ? <MiniChart values={traffic} label="Traffic over time"/> : <p className="muted">No traffic series was retained for this candidate.</p>}</section>
      </>}
      <ResultDetailPanel suspended={confirmDelete} selection={selection} onClose={() => setSelection(undefined)} returnFocus={returnFocus}>
      {selection && freshnessAlert}
      {selection === 'Traffic buckets' && <section className="panel">{buckets.length > 0 && <div className="table-wrap"><table aria-label="Candidate traffic buckets"><thead><tr><th>Bucket start</th><th>Flows</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>{buckets.slice(bucketPage * 50, (bucketPage + 1) * 50).map(bucket => <tr key={bucket.start}><td>{fmt(bucket.start)}</td><td>{bucket.flows}</td><td>{bucket.packets}</td><td>{formatBytes(bucket.bytes)}</td></tr>)}</tbody></table></div>}<div className="pagination"><span>Buckets {buckets.length ? bucketPage * 50 + 1 : 0}–{Math.min((bucketPage + 1) * 50, buckets.length)} of {buckets.length}</span><button type="button" disabled={bucketPage === 0} onClick={() => setBucketPage(bucketPage - 1)}>Previous traffic buckets</button><button type="button" disabled={(bucketPage + 1) * 50 >= buckets.length} onClick={() => setBucketPage(bucketPage + 1)}>Next traffic buckets</button></div></section>}
      {selection === 'Network context' && <section className="panel"><h2>Network context</h2><dl><dt>Protocols</dt><dd>{formatValue(protocols)}</dd><dt>Service ports</dt><dd>{formatValue(ports)}</dd><dt>Domains</dt><dd>{formatValue(domains)}</dd><dt>First observed</dt><dd>{fmt(candidate.first_seen)}</dd><dt>Last observed</dt><dd>{fmt(candidate.last_seen)}</dd><dt>Internal hosts</dt><dd>{formatValue(hosts)}</dd><dt>Sensors</dt><dd>{formatValue(sensors)}</dd><dt>Related attack targets</dt><dd>{formatValue(candidate.related_attack_targets)}</dd></dl></section>}
      {selection === 'Raw candidate' && <section className="panel"><h2>Retained candidate record</h2><pre aria-label="Retained candidate JSON">{JSON.stringify(candidate, null, 2)}</pre></section>}
      <CandidateAIAnalysis candidate={candidate} visible={selection === 'AI assessment'}/>
      <CandidateEnrichmentPanel candidate={candidate} visible={selection === '판정 및 외부 검증'} onUpdated={async () => { await q.refetch(); }} />
      <FlowReviewPanel candidate={candidate} available={!unavailable} visible={selection === 'Flow review'} navigation={detailNavigation}/>
      {evidenceInvalid && <p role="status">Selected evidence is no longer available. Select the retained evidence again.</p>}
      {selectedIndex !== undefined && evidence[selectedIndex] && <SelectedEvidence key={selectedIndex} item={evidence[selectedIndex]}/>}
      <section className={selection === '점수 조정 및 작업' ? "panel compact" : undefined}>{selection === '점수 조정 및 작업' && <><h2>점수 조정</h2>{adjustments.length ? <ul className="adjustments">
        {adjustments.map(({ kind, points, explanation }, index) => <li key={index}>
          <strong className={points < 0 ? 'critical' : 'low'}>{points > 0 ? '+' : ''}{points}</strong>
          <span title={typeof kind === 'string' || typeof kind === 'number' ? String(kind) : undefined}>
            {adjustmentLabel(kind, language)} · {explanation}
          </span>
        </li>)}
      </ul> : <p className="muted">적용된 점수 조정이 없습니다.</p>}<div className="actions">
        <RoleControl minimum="ANALYST"><button disabled={!candidate.job_id || exportPcap.isPending} onClick={() => exportPcap.mutate()}>{exportPcap.isPending ? 'Requesting export…' : 'Export candidate PCAP'}</button></RoleControl>
        <RoleControl minimum="ANALYST"><button className="secondary" disabled={!candidate.job_id || reanalyze.isPending} onClick={() => reanalyze.mutate()}>{reanalyze.isPending ? 'Creating reanalysis…' : 'Reanalyze'}</button></RoleControl>
        <RoleControl minimum="ANALYST"><button className="secondary" disabled={addToAllowlist.isPending} onClick={() => addToAllowlist.mutate({value: candidate.candidate_ip, type: 'IP', description: `Added from candidate ${candidate.id}`})}>
          {addToAllowlist.isPending ? 'Adding to allowlist…' : 'Add to Allowlist'}
        </button></RoleControl>
        <RoleControl minimum="ANALYST"><button className="danger" disabled={deleteCandidate.isPending} onClick={() => { if (authority.current) setConfirmDelete(true); }}>
          Delete candidate
        </button></RoleControl>
      </div></>}{[exportPcap, reanalyze, addToAllowlist, deleteCandidate].some(mutation => mutation.isPending) && <p role="status">Candidate operation pending…</p>}{(exportPcap.error || reanalyze.error || addToAllowlist.error || deleteCandidate.error) && <p role="alert" className="error-text">{[exportPcap.error?.message, reanalyze.error?.message, addToAllowlist.error?.message, deleteCandidate.error?.message].filter(Boolean).join(', ')}</p>}{notice && <p role="status">{notice}</p>}</section>
      </ResultDetailPanel>
      {confirmDelete && <CandidateDeleteConfirmation pending={deleteCandidate.isPending} onCancel={() => { deleteCandidate.reset(); setConfirmDelete(false); }}><h2 id="delete-candidate-title">Delete candidate permanently</h2><p>This removes {candidate.candidate_ip} from the analysis results. This action cannot be undone.</p>{deleteCandidate.error && <p role="alert" className="error-text">{deleteCandidate.error.message}</p>}<div className="actions"><button className="danger" disabled={deleteCandidate.isPending} onClick={() => deleteCandidate.mutate(authority)}>{deleteCandidate.isPending ? 'Deleting…' : 'Delete permanently'}</button><button data-cancel type="button" className="secondary" disabled={deleteCandidate.isPending} onClick={() => { deleteCandidate.reset(); setConfirmDelete(false); }}>Cancel</button></div></CandidateDeleteConfirmation>}
    </div>;
  };
  if (mismatched) return accepted ? renderCandidate(accepted) : mismatchAlert;
  return q.data ? renderCandidate(q.data) : <div className="candidate-result"><details className="candidate-identifier" open={identifierOpen} onToggle={event => setIdentifierOpen(event.currentTarget.open)}><summary>Candidate identifier</summary>{identifierOpen && <p className="record-id">Candidate {id}</p>}</details><AsyncState query={q}>{renderCandidate}</AsyncState></div>;
}
