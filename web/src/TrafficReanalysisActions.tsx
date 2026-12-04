import { useLayoutEffect, useRef } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, ApiError } from './api';
import { captureAuthentication, currentAuthentication, hasRole, type Authentication } from './authentication';
import { useReportLanguage } from './reportLanguageContext';

import { readTrafficSelection, type TrafficSelectionFilters, type TrafficReanalysisJob } from './reanalysisTrafficSelection';
export type { TrafficSelectionFilters, TrafficReanalysisJob } from './reanalysisTrafficSelection';
type Owner = { signature: string; current: boolean; authentication: Authentication };
type Invocation = { jobId: string; owner: Owner; body: { idempotency_key: string; traffic_selection: TrafficSelectionFilters } };
function freezeWire(value: unknown): void {
  if (value && typeof value === 'object') { Object.values(value).forEach(freezeWire); Object.freeze(value); }
}

export default function TrafficReanalysisActions({ job, selection, visible, intentOwner }: { job: TrafficReanalysisJob; selection: TrafficSelectionFilters; visible: boolean; intentOwner: string }) {
  const eligible = readTrafficSelection(job) !== null && hasRole('ANALYST') && (job.analysis?.module ?? 'c2') === 'c2' && Boolean(job.dataset_id) && ['COMPLETED', 'PARTIALLY_COMPLETED'].includes(job.status);
  const authentication = captureAuthentication();
  const signature = JSON.stringify([job.id, job.dataset_id, job.status, job.traffic_selection, eligible, selection, intentOwner, authentication.epoch]);
  const active = useRef<Owner>({ signature, current: true, authentication });
  if (active.current.signature !== signature) {
    active.current.current = false;
    active.current = { signature, current: true, authentication };
  }
  const owner = active.current;
  useLayoutEffect(() => {
    owner.current = true;
    return () => { owner.current = false; };
  }, [owner]);
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const navigate = useNavigate();
  const pending = useRef<Invocation | undefined>(undefined);
  const mutation = useMutation({
    mutationFn: (invocation: Invocation) => {
      if (!invocation.owner.current || !currentAuthentication(invocation.owner.authentication) || !hasRole('ANALYST')) throw new Error('Reanalysis request retired before dispatch. Review the current source and filters.');
      return api.post<{ id: string }>(`/analysis-jobs/${encodeURIComponent(invocation.jobId)}/reanalyze`, invocation.body);
    },
    onSuccess: (created, invocation) => { if (invocation.owner.current && currentAuthentication(invocation.owner.authentication) && hasRole('ANALYST')) navigate(`/analyses/${encodeURIComponent(created.id)}`); },
    onSettled: (_data, _error, invocation) => { if (pending.current === invocation) pending.current = undefined; },
  });
  const submit = (filters: TrafficSelectionFilters) => {
    if (pending.current || !owner.current || !eligible || !currentAuthentication(owner.authentication) || !hasRole('ANALYST')) return;
    const body = { idempotency_key: crypto.randomUUID(), traffic_selection: JSON.parse(JSON.stringify(filters)) as TrafficSelectionFilters };
    freezeWire(body);
    const invocation = Object.freeze({ jobId: job.id, owner, body });
    pending.current = invocation;
    mutation.mutate(invocation);
  };
  const retry = () => {
    const invocation = mutation.variables;
    if (!invocation || pending.current || !invocation.owner.current || !eligible || !currentAuthentication(invocation.owner.authentication) || !hasRole('ANALYST')) return;
    pending.current = invocation;
    mutation.mutate(invocation);
  };
  const messages: Record<string, string> = {
    REANALYSIS_NO_MATCHING_TRAFFIC: t('No traffic matched. Adjust the applied filters; no child analysis was created.', '일치하는 트래픽이 없습니다. 적용한 필터를 조정하세요. 자식 분석은 생성되지 않았습니다.'),
    REANALYSIS_SELECTION_SOURCE_UNAVAILABLE: t('Original retained traffic is unavailable. Restore or replacement requires the original source; inherited reanalysis may still be possible.', '보존된 원본 트래픽을 사용할 수 없습니다. 복원 또는 대체에는 원본 작업이 필요합니다. 현재 선택을 상속하는 재분석은 가능할 수 있습니다.'),
    REANALYSIS_SELECTION_SOURCE_NOT_FINAL: t('The original source must be completed or partially completed before selecting traffic.', '트래픽을 선택하려면 원본 작업이 완료 또는 부분 완료 상태여야 합니다.'),
    REANALYSIS_REQUEST_IDEMPOTENCY_CONFLICT: t('This request key belongs to different reanalysis criteria. Review the current intent before starting a new request.', '이 요청 키는 다른 재분석 조건에 연결되어 있습니다. 새 요청 전에 현재 조건을 검토하세요.'),
  };
  const errorText = mutation.error instanceof ApiError ? messages[mutation.error.code] ?? mutation.error.message : mutation.error?.message;
  const feedbackCurrent = mutation.variables && currentAuthentication(mutation.variables.owner.authentication);
  return <section className={visible ? 'traffic-reanalysis-actions' : undefined} aria-label={t('Traffic reanalysis', '트래픽 재분석')}>
    {mutation.isPending && <p role="status">{t('Creating traffic reanalysis…', '트래픽 재분석 생성 중…')}</p>}
    {feedbackCurrent && <p className="record-id">{t('Parent analysis', '부모 작업')}: {mutation.variables.jobId}</p>}
    {mutation.error && feedbackCurrent && <p role="alert">{errorText}</p>}
    {visible && eligible && mutation.isError && mutation.variables.owner.current && feedbackCurrent && <button type="button" disabled={mutation.isPending} onClick={retry}>{t('Retry exact traffic reanalysis', '동일한 트래픽 재분석 재시도')}</button>}
    {mutation.isSuccess && currentAuthentication(mutation.variables.owner.authentication) && <p role="status"><Link to={`/analyses/${encodeURIComponent(mutation.data.id)}`}>{t('View created reanalysis', '생성된 재분석 보기')}: {mutation.data.id}</Link></p>}
    {visible && eligible && <>
      <h3>{t('Reanalyze retained traffic', '보존된 트래픽 재분석')}</h3>
      <p>{t('Uses the last applied conditions across retained source traffic, not this 50-row page. Unsaved draft changes are not sent. Detector weights, candidate cap and single-host policy are inherited.', '현재 50행 페이지가 아닌 보존된 원본 트래픽 전체에 마지막으로 적용한 조건을 사용합니다. 적용하지 않은 초안은 전송하지 않습니다. 탐지 가중치, 후보 제한과 단일 호스트 정책은 상속합니다.')}</p>
      <p>{t('Endpoint IP/CIDR matches either endpoint in both directions. Conditions within a group are AND; include groups are OR; any exclusion wins.', 'Endpoint IP/CIDR은 양방향의 어느 끝점과도 일치합니다. 그룹 내 조건은 AND, 포함 그룹 간은 OR이며 제외 조건이 우선합니다.')}</p>
      <p>{t('Narrowing to one host does not enable single-host detection. Opt in separately when appropriate; benign periodic traffic can also match. Restoring original traffic cannot recover uncaptured packets. Table Reset only resets review filters.', '한 호스트로 좁혀도 단일 호스트 탐지가 자동으로 활성화되지 않습니다. 필요하면 별도로 선택하세요. 정상 주기 통신도 일치할 수 있습니다. 원본 복원으로 수집되지 않은 패킷을 복구할 수 없으며 표의 Reset은 검토 필터만 초기화합니다.')}</p>
    </>}
    {visible && eligible && <div className="row-actions"><button type="button" disabled={mutation.isPending} onClick={() => submit(selection)}>{t('Reanalyze with applied filters', '적용한 필터로 재분석')}</button><button type="button" className="secondary" disabled={mutation.isPending} onClick={() => submit({ include_filters: [], exclude_filters: [] })}>{t('Reanalyze original traffic', '원본 전체로 재분석')}</button></div>}
  </section>;
}
