import { useLayoutEffect, useRef, useState } from 'react';
import { ApiError } from './api';
import { captureAuthentication, currentAuthentication } from './authentication';
import { requestDiscoveryQueue, reviewHistory, type DiscoveryPage } from './discoveryQueue';
import { useReportLanguage } from './reportLanguageContext';

type Translate = (en: string, ko: string) => string;

function failure(status: number, t: Translate) {
  switch (status) {
    case 403: return t('Review access denied.', '검토 권한이 없습니다.');
    case 404: return t('No saved review found.', '저장된 검토가 없습니다.');
    case 409: return t('Conflicting or unsupported job source.', '작업 원본이 일치하지 않거나 지원되지 않습니다.');
    case 413: return t('Review limit exceeded.', '검토 한도를 초과했습니다.');
    case 503: return t('Review service is busy or unavailable.', '검토 서비스가 혼잡하거나 사용 불가 상태입니다.');
    case 0: return t('Could not verify the review.', '검토 결과를 검증할 수 없습니다.');
    default: return t('Review request failed.', '검토 요청에 실패했습니다.');
  }
}

type ReportProps = { data: DiscoveryPage; t: Translate };

function Peers({ data, t }: ReportProps) {
  const label = t('Review peers', '검토 대상');
  const priorities = { BOTH: t('IOC + behavior', 'IOC + 행동'), IOC: 'IOC', BEHAVIOR: t('Behavior', '행동') };
  const tags = { CERT_SHA256: t('Certificate SHA-256', '인증서 SHA-256'), DOMAIN: t('Domain', '도메인'), IP: 'IP' };
  const reasons = {
    DISCOVERY_RESERVED: t('Selected · Reserved', '선택 · 탐색 예약'), RANKED: t('Selected · Ranked', '선택 · 순위'),
    BUDGET_LIMIT: t('Omitted · Budget limit', '미선택 · 한도 초과'),
  };
  return <>
    <p>{t('Priority: both groups first, then IOC, then behavior. Exact matches form one IOC group. Timing belongs to behavior. Repeated matches get no extra votes.', '우선순위는 두 그룹 모두, IOC, 행동 순입니다. 정확히 일치한 지표는 하나의 IOC 그룹이며 시간 패턴은 행동에 포함됩니다. 중복 일치는 가중하지 않습니다.')}</p>
    <p className="muted">{t('Selection follows the combined limit of 5, including rule-only peers. A dash means no score or match was recorded.', '규칙 전용 대상을 포함한 통합 한도 5개를 기준으로 선택합니다. 대시는 기록된 점수 또는 일치 항목이 없음을 뜻합니다.')}</p>
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      <table aria-label={label}><thead><tr>
        <th scope="col">{t('Peer IP', '상대 IP')}</th><th scope="col">{t('Priority basis', '우선순위 근거')}</th>
        <th scope="col">{t('Original rule score', '원본 규칙 점수')}</th><th scope="col">{t('Behavior score', '행동 점수')}</th>
        <th scope="col">{t('Exact IOC matches', '정확히 일치한 IOC')}</th><th scope="col">{t('Combined selection', '통합 선택')}</th>
      </tr></thead><tbody>{data.items.map(row => <tr key={row.ip}>
        <th scope="row">{row.ip}</th><td>{priorities[row.priority]}</td><td>{row.rule ?? '—'}</td>
        <td>{row.behavior ?? '—'}{row.timing && t(' · Timing', ' · 시간 패턴')}</td>
        <td>{row.kinds.length ? <>{row.kinds.map(kind => tags[kind]).join(', ')} · {t(`${row.distinct} distinct`, `중복 제외 ${row.distinct}개`)}</> : '—'}</td>
        <td>{reasons[row.reason]}</td>
      </tr>)}</tbody></table>
    </div>
  </>;
}

function Comparison({ data, t }: ReportProps) {
  const [open, setOpen] = useState(false);
  const label = t('Selections compared with rules', '규칙 기준 선택 비교');
  const names = {
    RULE: t('Rules', '규칙'), BEHAVIOR: t('Rules + behavior', '규칙 + 행동'),
    IOC: t('Rules + IOC', '규칙 + IOC'), COMBINED: t('Combined', '통합'),
  };
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t('Compare selections · Fixed limit: 5', '선택 비교 · 고정 한도 5개')}</summary>
    {open && <>
      <p>{t('Each pool includes rule-only peers, who are not in the review list. Gains and displacements are changes from rules alone, not measured accuracy. No model calls are made.', '각 후보 풀에는 검토 목록에 없는 규칙 전용 대상도 포함됩니다. 추가·대체된 대상은 규칙만 적용했을 때와의 차이이며 측정된 정확도가 아닙니다. 모델을 호출하지 않습니다.')}</p>
      <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
        <table aria-label={label}><thead><tr>
          <th scope="col">{t('Basis', '기준')}</th><th scope="col">{t('Pool', '후보 수')}</th>
          <th scope="col">{t('Selected', '선택')}</th><th scope="col">{t('Gained', '추가')}</th><th scope="col">{t('Displaced', '대체됨')}</th>
        </tr></thead><tbody>{data.arms.map(arm => <tr key={arm.name}>
          <th scope="row">{names[arm.name]}</th><td>{arm.pool}</td>
          <td>{arm.selected.join(', ') || '—'}</td><td>{arm.gained.join(', ') || '—'}</td><td>{arm.displaced.join(', ') || '—'}</td>
        </tr>)}</tbody></table>
      </div>
    </>}
  </details>;
}

function coverageLabel(code: string, t: Translate) {
  switch (code) {
    case 'PRODUCER_COMPLETENESS_UNKNOWN': return t('Source completeness is unknown.', '원본 데이터의 완전성을 알 수 없습니다.');
    case 'SOURCE_PARTIAL': return t('Incomplete capture: recurrence excluded.', '수집이 불완전해 주기성을 제외했습니다.');
    case 'AGGREGATED_FLOW_TIMING_UNAVAILABLE': return t('Aggregate rows do not establish packet timing.', '집계 행으로 패킷 주기를 판단할 수 없습니다.');
    case 'CAPTURE_CLOCK_UNCERTAINTY': return t('Capture clock uncertainty: recurrence excluded from behavior scoring.', '수집 시계의 정확도가 불확실해 행동 점수에서 주기성을 제외했습니다.');
    case 'CAPTURE_CLOCK_UNOBSERVED': return t('Clock offset not recorded. Recurrence can still count if other checks pass.', '시계 오차가 기록되지 않았습니다. 다른 조건을 충족하면 주기성을 행동 점수에 반영할 수 있습니다.');
    case 'CAPTURE_COMPLETENESS_UNVERIFIED': return t('Capture completeness unverified.', '수집 누락 여부는 미확인입니다.');
    case 'COMMON_SERVICES_EXCLUDED': return t('Common services omitted from behavior ranking.', '공용 서비스는 행동 순위에서 제외했습니다.');
    case 'INSUFFICIENT_DISTINCT_TIMESTAMPS': return t('Some streams have too few distinct timestamps to assess recurrence.', '일부 통신은 서로 다른 관측 시각이 부족해 주기성을 판단할 수 없습니다.');
    case 'INSUFFICIENT_FEATURE_COHORT': return t('Not enough peers for some comparisons.', '일부 특성의 비교 대상이 부족합니다.');
    case 'INSUFFICIENT_SERVICE_COHORT': return t('Too few peers on the same service.', '같은 서비스의 비교 대상이 부족합니다.');
    case 'INSUFFICIENT_STREAM_SAMPLES': return t('Too few records on some streams.', '일부 통신의 관측 표본이 부족합니다.');
    case 'MULTISTREAM_BEST_ONLY': return t('Only the strongest behavior per peer is shown.', '상대 IP별로 가장 두드러진 행동만 표시합니다.');
    case 'PCAP_ORIGINAL_UNAVAILABLE': return t('Unverified capture names and certificates excluded.', '원본 대조가 안 된 이름과 인증서는 제외했습니다.');
    case 'SUPPRESSED_CONTROL_OR_RETRY_ROWS': return t('Control or retry traffic excluded.', '제어 또는 재시도 트래픽을 제외했습니다.');
    case 'TRUSTED_PEERS_EXCLUDED': return t('Trusted peers excluded.', '신뢰 대상으로 등록된 IP를 제외했습니다.');
    default: return t('Additional coverage limitation.', '추가 관측 제한이 있습니다.');
  }
}

function Coverage({ data, t }: ReportProps) {
  const { snapshot, reviewedAt } = data;
  const state = {
    MISSING: t('Missing', '없음'), READY: t('Ready', '사용 가능'),
    EXPIRED: t('Expired', '만료'), FUTURE: t('Not yet valid', '승인 전'),
  }[snapshot.state];
  return <>
    <p>{t(`Observed rows: ${data.observed} · Excluded peers: ${data.excluded}`, `관측 ${data.observed}행 · 제외된 상대 IP ${data.excluded}개`)}</p>
    <p>{t('Snapshot at review', '검토 시점 스냅샷')}: <strong>{state}</strong> · <time dateTime={reviewedAt}>{reviewedAt}</time></p>
    {snapshot.state !== 'MISSING' && <p>
      {t('Revision', '버전')}: {snapshot.revision} · {t('Approved', '승인')}: {snapshot.approved} · {t('Expires', '만료')}: {snapshot.expires} ·{' '}
      {snapshot.state === 'READY'
        ? t(`Outside the matching window: ${snapshot.outside}`, `매칭 기간 밖의 관측: ${snapshot.outside}행`)
        : t('Outside the matching window: not evaluated', '매칭 기간 밖의 관측: 미평가')}
    </p>}
    <p className="muted">{t('History not evaluated · External intelligence not queried', '과거 이력 미평가 · 외부 위협 정보 미조회')}</p>
    {data.warnings.map(code => <p className="warning" key={code}>
      {coverageLabel(code, t)} <small>{code}</small>
    </p>)}
  </>;
}

export default function DiscoveryQueue({ jobId }: { jobId: string }) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<DiscoveryPage>();
  const [error, setError] = useState<{ status: number; write: boolean }>();
  // App keys the shell by authentication epoch and the detail by selected job.
  // Retire the request as soon as that owner leaves, not after the next paint.
  const [owner] = useState(captureAuthentication);
  const [verifyPage] = useState(reviewHistory);
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => active.current?.abort(), []);
  const [pending, setPending] = useState<'GET' | 'POST'>();
  const [locked, setLocked] = useState(false);
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const title = t('Manual review queue', '수동 검토 대기열');
  const pages = data ? Math.ceil(data.total / 20) : 0;
  async function load(method: 'GET' | 'POST', page = 1) {
    if (active.current || (method === 'POST' && locked)) return;
    if (!currentAuthentication(owner)) { setOpen(false); return; }
    const controller = new AbortController();
    active.current = controller;
    setPending(method);
    if (method === 'POST') setLocked(true);
    setError(undefined);
    try {
      const result = await requestDiscoveryQueue(jobId, method, page, controller.signal);
      if (!currentAuthentication(owner, controller.signal)) return;
      verifyPage(result);
      setData(result);
      setLocked(true);
    } catch (cause) {
      if (!currentAuthentication(owner, controller.signal)) return;
      setData(undefined);
      const status = cause instanceof ApiError ? cause.status : 0;
      if (method === 'GET' && status === 404) setLocked(false);
      setError({ status, write: method === 'POST' });
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setPending(undefined);
    }
  }
  if (!jobId || !currentAuthentication(owner)) return null;
  return <section aria-label={title} className="c2-observations">
    <details onToggle={event => setOpen(event.currentTarget.open)}>
      <summary><strong>{title}</strong></summary>
      {open && <>
        <p>{t('Use this queue to prioritize manual checks. Priority is not a probability of malicious activity. Missing data or no match does not mean a peer is benign.', '수동으로 확인할 순서를 정하는 목록입니다. 우선순위는 악성 확률이 아닙니다. 자료가 없거나 일치하지 않아도 정상으로 판단할 수 없습니다.')}</p>
        <p className="muted">{t('One saved review per job. Creating it again returns the original review without changing rule scores or candidates.', '작업당 한 번만 저장합니다. 다시 생성해도 기존 검토를 반환하며 규칙 점수나 후보를 바꾸지 않습니다.')}</p>
        <div className="row-actions c2-header-actions">
          <button type="button" className="secondary" disabled={!!pending} onClick={() => load('GET')}>{t('Load saved review', '저장된 검토 불러오기')}</button>
          <button type="button" disabled={!!pending || locked} onClick={() => load('POST')}>{t('Create review', '검토 생성')}</button>
        </div>
        <p role="status">
          {pending ? (pending === 'POST' ? t('Creating review…', '검토 생성 중…') : t('Loading review…', '검토 불러오는 중…')) : data && <>
            <strong>{t(`Review peers: ${data.total} · Selected: ${data.selected} · Omitted: ${data.omitted}`, `검토 대상 ${data.total}개 · 선택 ${data.selected}개 · 미선택 ${data.omitted}개`)}</strong>
            {pages > 1 && t(` · Page ${data.page} of ${pages}`, ` · ${data.page} / ${pages}페이지`)}
          </>}
        </p>
        {error && <p className="error-text" role="alert">{failure(error.status, t)}{' '}
          {error.write && t('Creation unconfirmed. Load the saved review to check.', '생성 여부를 확인할 수 없습니다. 저장된 검토를 불러와 확인하세요.')}
        </p>}
        {data && <>
          {!data.total && <p>{t('No review peers. This is not a safety verdict.', '검토 대상이 없습니다. 안전하다는 뜻은 아닙니다.')}</p>}
          <Coverage data={data} t={t}/>
          <Comparison data={data} t={t}/>
          {pages > 1 && <div className="row-actions c2-header-actions" role="group" aria-label={t('Review pages', '검토 페이지')}>
            <button type="button" className="secondary" disabled={!!pending || data.page <= 1} onClick={() => load('GET', data.page - 1)}>{t('Previous review page', '이전 검토 페이지')}</button>
            <button type="button" className="secondary" disabled={!!pending || data.page >= pages} onClick={() => load('GET', data.page + 1)}>{t('Next review page', '다음 검토 페이지')}</button>
          </div>}
          {data.total > 0 && <Peers data={data} t={t}/>}
        </>}
      </>}
    </details>
  </section>;
}
