import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api } from './api';
import { idempotencyKey } from './idempotencyKey';
import { terminalStatuses, type Job } from './analysis';
import { captureAuthentication, currentAuthentication, hasRole, type Authentication } from './authentication';
import { boundChild, canCompare, integer, savedCounts } from './c2ReanalysisComparison';
import { useReportLanguage } from './reportLanguageContext';
import './c2ReanalysisComparison.css';

type Preset = 'host' | 'hunting';
type Request = { preset: Preset; key: string };

function savedSettings(job: Job, t: (en: string, ko: string) => string) {
  const settings = job.analysis ?? {};
  const policy = settings.c2_policy_version;
  const host = settings.single_host_detection_enabled;
  const weights = settings.detector_weights;
  const weight = weights && typeof weights === 'object' && 'single_host_composite_beacon' in weights
    ? weights.single_host_composite_beacon : undefined;
  const target = settings.target_ip;
  return [
    [t('Policy', '정책'), policy === 'service-v1' || policy === 'legacy' ? policy : undefined],
    [t('Single-host detection', '단일 호스트 탐지'), typeof host === 'boolean' ? host ? t('On', '사용') : t('Off', '사용 안 함') : undefined],
    [t('Single-host weight', '단일 호스트 가중치'), typeof weight === 'number' && weight >= 0 && weight <= 2 ? weight : undefined],
    [t('Minimum score', '최소 점수'), integer(settings.minimum_candidate_score, 0, 100)],
    [t('Candidate cap', '후보 한도'), integer(settings.max_candidates, 1, 10000)],
    [t('Minimum clients', '최소 클라이언트 수'), integer(settings.minimum_distinct_clients, 2, 100000)],
    [t('Command window (s)', '명령 연관 시간(초)'), integer(settings.command_correlation_window_seconds, 1, 30)],
    [t('Target IP', '대상 IP'), typeof target === 'string' && /^[a-fA-F0-9.:]{1,45}$/.test(target) ? target : undefined],
  ] as const;
}

function ComparisonTable({ name, children }: { name: string; children: ReactNode }) {
  return <div role="group" aria-label={name} tabIndex={0} className="c2-comparison-table">
    <table aria-label={name}>{children}</table>
  </div>;
}

function CountComparison({ original, child }: { original: Job; child: Job }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const unknown = t('Unknown', '알 수 없음');
  const parent = savedCounts(original);
  const next = savedCounts(child);
  const rows = [
    [t('Flow rows', '흐름 행'), parent.flows, next.flows],
    [t('Scored IPs', '점수 산출 IP'), parent.scored, next.scored],
    [t('Eligible', '선택 대상'), parent.eligible, next.eligible],
    [t('Selected at analysis', '분석 시 선택'), parent.selected, next.selected],
    [t('Omitted by cap', '한도 초과 제외'), parent.omitted, next.omitted],
    [t('Saved job count', '작업에 기록된 후보'), parent.retained, next.retained],
  ] as const;
  return <>
    <ComparisonTable name={t('Saved counts', '저장된 집계')}>
      <thead><tr><th scope="col">{t('Counts', '집계')}</th><th scope="col">{t('Original', '원본')}</th>
        <th scope="col">{t('Child', '자식')}</th><th scope="col">{t('Child − original', '자식 − 원본')}</th></tr></thead>
      <tbody>{rows.map(([label, a, b]) => {
        const delta = a !== undefined && b !== undefined ? b - a : undefined;
        return <tr key={label}><th scope="row">{label}</th><td>{a ?? unknown}</td><td>{b ?? unknown}</td>
          <td>{delta !== undefined && delta > 0 ? `+${delta}` : delta ?? unknown}</td></tr>;
      })}</tbody>
    </ComparisonTable>
    {(parent.inconsistent || next.inconsistent) && <p role="alert">{t('Inconsistent saved counts. Check the two job records.',
      '저장된 집계가 일치하지 않습니다. 두 작업 기록을 확인하세요.')}</p>}
    <p>{t('Unknown is not zero. These are separate snapshots, not proof of improvement or of what caused a difference. Saved job counts may not reflect later deletions. Check each candidate list for current retention.',
      '알 수 없음은 0을 뜻하지 않습니다. 서로 다른 시점의 기록이며 개선이나 차이의 원인을 입증하지 않습니다. 작업에 기록된 후보 수에는 이후 삭제가 반영되지 않을 수 있습니다. 현재 보존 수는 각 후보 목록에서 확인하세요.')}</p>
    {([parent, next]).map((data, index) => data.notes?.map(({ code, text }) => <p key={code} className="warning">
      {index === 0 ? t('Original', '원본') : t('Child', '자식')}: {t(text[0], text[1])} · <code>{code}</code>
    </p>))}
  </>;
}

type Props = { job: Job; visible: boolean };

export default function C2ReanalysisComparison({ job, visible }: Props) {
  if (!hasRole('ANALYST') || !canCompare(job)) return null;
  const authentication = captureAuthentication();
  // A work-tab switch is presentation only. A new snapshot or epoch retires
  // every callback and receipt, even if the old key later returns (A → B → A).
  const scope = JSON.stringify([job.id, job.dataset_id, job.completed_at, job.analysis,
    job.traffic_selection, job.candidate_selection, authentication.epoch]);
  return <Comparison key={scope} job={job} visible={visible} authentication={authentication}/>;
}

function Comparison({ job, visible, authentication }: Props & { authentication: Authentication }) {
  const active = useRef(false);
  useLayoutEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  const current = () => active.current && currentAuthentication(authentication) && hasRole('ANALYST');
  const [receipt, setReceipt] = useState<Request & { id: string }>();
  const [result, setResult] = useState<Job | null>();
  const [unverified, setUnverified] = useState<Request>();
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const locked = useRef(false);
  const [busy, setBusy] = useState(false);
  if (!currentAuthentication(authentication) || !hasRole('ANALYST')) return null;
  const pending = busy && <p role="status">{receipt ? t('Refreshing comparison…', '비교 조회 중…') : t('Creating comparison…', '비교 작업 생성 중…')}</p>;
  const alert = unverified && <p role="alert">{t('Could not verify the child. Check analysis history before starting another job.',
    '자식 분석을 확인하지 못했습니다. 다른 작업을 시작하기 전에 분석 이력을 확인하세요.')}</p>;
  if (!visible) return pending || alert || null;
  const title = t('Compare C2 reanalysis', 'C2 재분석 비교');
  const label = (preset: Preset) => preset === 'hunting' ? t('Hunting', '헌팅') : t('Single-host only', '단일 호스트만');
  function begin() {
    if (locked.current || !current()) return false;
    locked.current = true;
    setBusy(true);
    setResult(undefined);
    return true;
  }
  function end() {
    locked.current = false;
    if (active.current) {
      if (!current()) setReceipt(undefined);
      setBusy(false);
    }
  }
  async function create(preset: Preset) {
    if (!begin()) return;
    setReceipt(undefined);
    setUnverified(undefined);
    const intent = unverified?.preset === preset ? unverified : { preset, key: idempotencyKey() };
    try {
      const request = Object.freeze({
        idempotency_key: intent.key, single_host_detection_enabled: true,
        ...(preset === 'hunting' ? { c2_policy_version: 'service-v1' } : {}),
      });
      const child = await api.post<Job>(`/analysis-jobs/${encodeURIComponent(job.id)}/reanalyze`, request);
      if (!current()) return;
      if (boundChild(child, job, intent.key)) setReceipt({ ...intent, id: child.id });
      else setUnverified(intent);
    } catch {
      if (current()) setUnverified(intent);
    } finally {
      end();
    }
  }
  async function refresh() {
    if (!receipt || !begin()) return;
    try {
      const child = await api.get<Job>(`/analysis-jobs/${encodeURIComponent(receipt.id)}`);
      if (current()) setResult(boundChild(child, job, receipt.key) && child.id === receipt.id ? child : null);
    } catch {
      if (current()) setResult(null);
    } finally {
      end();
    }
  }
  const completed = result?.status === 'COMPLETED' ? result : undefined;
  const savedChild = completed && savedSettings(completed, t);
  const warnings = result?.warnings;
  const readable = Array.isArray(warnings) ? warnings.filter(value => typeof value === 'string' && value.trim()) : [];
  return <section lang={language} className="panel compact c2-comparison" aria-label={title}>
    <h2>{title}</h2>
    <div className="record-id">{t('Original', '원본')} · {job.id} · {t('Dataset', '데이터셋')}: {job.dataset_id}</div>
    <ComparisonTable name={t('Recorded settings', '저장된 설정')}>
      <thead><tr><th scope="col">{t('Setting', '설정')}</th><th scope="col">{t('Original', '원본')}</th>
        {savedChild && <th scope="col">{t('Child', '자식')}</th>}</tr></thead>
      <tbody>{savedSettings(job, t).map(([label, value], index) => <tr key={label}>
        <th scope="row">{label}</th><td>{value ?? t('Not recorded', '기록 없음')}</td>
        {savedChild && <td>{savedChild[index][1] ?? t('Not recorded', '기록 없음')}</td>}
      </tr>)}</tbody>
    </ComparisonTable>
    <p>{t('Use retained traffic from this job only. Both presets inherit the target, minimum score, weights and cap; no global defaults change.',
      '이 작업의 보존 트래픽만 사용합니다. 두 방식 모두 대상, 최소 점수, 가중치와 후보 한도를 상속하며 전역 기본값은 바꾸지 않습니다.')}</p>
    <p className="warning">{t('Normal keepalives can cause false positives. Reanalysis cannot recover missing traffic. The cap may omit eligible candidates.',
      '정상 주기 통신도 오탐될 수 있습니다. 재분석으로 누락된 트래픽을 복구할 수 없습니다. 한도를 초과한 후보는 제외될 수 있습니다.')}</p>
    <p>{t('Single-host only: enable per-host checks under the inherited policy. This does not restrict traffic to one host. Hunting: single-host + service-v1 (service-aware checks).',
      '단일 호스트만: 기존 정책에서 호스트별 탐지를 켭니다. 트래픽을 한 호스트로 제한하지 않습니다. 헌팅: 단일 호스트 탐지 + service-v1(서비스별 검사).')}</p>
    {job.analysis?.single_host_detection_enabled === true && <p className="muted">
      {job.analysis.c2_policy_version === 'service-v1'
        ? t('Both presets match the recorded switches. Either action requests a separate job.', '두 방식 모두 저장된 설정과 일치합니다. 실행하면 별도 작업을 요청합니다.')
        : t('Single-host detection is already on. Running it again requests a separate job.', '단일 호스트 탐지는 이미 켜져 있습니다. 다시 실행하면 별도 작업을 요청합니다.')}
    </p>}
    <div className="row-actions">
      {(['host', 'hunting'] as const).map(preset => <button key={preset} disabled={busy} type="button" onClick={() => void create(preset)}>
        {unverified?.preset === preset ? `${t('Retry same request', '동일 요청 재시도')}: ${label(preset)}`
          : preset === 'host' ? t('Run single-host only', '단일 호스트만 켜고 실행') : t('Run hunting', '헌팅 실행')}
      </button>)}
    </div>
    {pending}
    {alert}
    {receipt && <p role="status">
      {t('Requested', '요청')}: {label(receipt.preset)} · {' '}
      <Link to={`/analyses/${encodeURIComponent(receipt.id)}`}>{t('Open child analysis', '자식 분석 열기')}: {receipt.id}</Link>
    </p>}
    {receipt && <button disabled={busy} type="button" className="secondary" onClick={() => void refresh()}>{t('Refresh comparison', '비교 새로고침')}</button>}
    {result === null && <p role="alert">{t('Could not verify the child read. Refresh to check again.', '자식 분석 조회를 확인하지 못했습니다. 다시 새로고침하세요.')}</p>}
    {result && !completed && <p role={terminalStatuses.has(result.status) ? 'alert' : 'status'}>
      {t('Child status', '자식 상태')}: {result.status}. {t('Only completed jobs can be compared.', '완료된 작업만 비교할 수 있습니다.')}
    </p>}
    {completed && <CountComparison original={job} child={completed}/>}
    {readable.map((warning, index) => <p key={index} className="warning">{t('Child', '자식')}: {warning}</p>)}
    {warnings !== undefined && (!Array.isArray(warnings) || warnings.length !== readable.length) &&
      <p role="alert">{t('Some child warnings could not be displayed.', '자식 분석 경고 일부를 표시할 수 없습니다.')}</p>}
  </section>;
}
