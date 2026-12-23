import type { Job } from './analysis';
import { deliveryLimits, isSelectedC2Result, readCoverage, sourceRows, type PolicyWarning } from './c2DetectionCoverage';
import { useReportLanguage } from './reportLanguageContext';
import './c2DetectionCoverage.css';

export default function C2DetectionCoverage({ job, selectedId }: { job: Job; selectedId: string }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  if (!isSelectedC2Result(job, selectedId)) return null;
  const coverage = readCoverage(job);
  const rows = sourceRows(job);
  const delivery = deliveryLimits(job);
  const sourceWarnings = [
    delivery.partial && t('Flow batch delivery is partial. Some data may be missing or unverified.', '일부 Flow 배치가 누락되었거나 전달 검증이 완료되지 않았습니다.'),
    delivery.unconfirmed && t('Flow batch delivery is unconfirmed.', 'Flow 배치 전달 완료를 확인할 수 없습니다.'),
    delivery.missing && t('Missing batch sequences recorded.', '배치 순번 누락이 기록되었습니다.'),
    delivery.uncertainStreams && t('Some streams are unconfirmed.', '일부 스트림 전달 여부를 확인할 수 없습니다.'),
    delivery.incomplete && t('Incomplete capture.', '캡처가 불완전합니다.'),
    delivery.loss && t('Capture loss reported.', '캡처 손실이 보고되었습니다.'),
    delivery.skew && t('Sensor clock skew detected.', '센서 시계 오차가 감지되었습니다.'),
    delivery.cut && t('Packet limit reached.', '패킷 한도에 도달했습니다.'),
    delivery.skipped && t('Parser skipped packets.', '파싱에서 제외된 패킷이 있습니다.'),
  ].filter(Boolean);
  const selection = coverage?.selection;
  const unknown = t('Unknown', '확인 불가');
  const scored = coverage?.scored ?? unknown;
  const labels: Record<PolicyWarning, string> = {
    COMMAND_LEGACY_FALLBACK: t('Command correlation used legacy rules.', '명령 상관 분석에 기존 규칙을 사용했습니다.'),
    SERVICE_POLICY_APPLIED: t('Service policy applied', '서비스 정책 적용'),
    SERVICE_SCOPE_AMBIGUOUS: t('Service grouping was ambiguous for some evidence.', '일부 근거는 서비스 구분이 모호합니다.'),
    SERVICE_SCOPE_FALLBACK: t('Scoring fell back to legacy rules instead of grouping by service.', '서비스별 구분 대신 점수 계산에 기존 규칙을 사용했습니다.'),
    TRACE_TRUNCATED: t('Trace limit reached: per-IP omission reasons are unavailable.', '추적 한도 도달: IP별 제외 사유는 확인할 수 없습니다.'),
  };
  const limitations = coverage?.warnings.filter(code => code !== 'SERVICE_POLICY_APPLIED') ?? [];
  const title = t('Detection coverage', '탐지 범위');
  const selectionTitle = t('Candidate selection at analysis time', '분석 시점 후보 선택');
  return <section aria-label={title} lang={language} className="c2-detection-coverage">
    <h3>{title}</h3>
    {job.status === 'PARTIALLY_COMPLETED' && <span className="warning"> · {t('Partial result', '부분 결과')}</span>}
    <p className="coverage-counts"> · {t('Observed source flow rows', '관측 원본 Flow 행')}: {rows?.source ?? unknown}
      {rows?.selected !== undefined && <> · {t('Rows selected for this job', '이 작업에 선택한 행')}: {rows.selected}</>}
      {(rows?.selected !== undefined || job.analysis?.target_ip) ? t(' (not target-IP matches)', ' (대상 IP 일치 수 아님)') : null}
      {' · '}{t('Evaluated IPs', '평가한 IP')}: {scored}
      {coverage?.warnings.includes('SERVICE_POLICY_APPLIED') && <> · {labels.SERVICE_POLICY_APPLIED}</>}
    </p>
    {rows === null && <p className="warning">{t('Source counts could not be verified.', '원본 집계를 검증할 수 없습니다.')}</p>}
    {selection ? <div role={selection.truncated ? 'alert' : 'status'} aria-label={selectionTitle} className={selection.truncated ? 'warning' : 'muted'}>
      <p><strong>{selectionTitle}</strong> ({t('not the current retained count', '현재 보존 수와 구분')}):{' '}
        {t(`${selection.selected_count} of ${selection.eligible_count} eligible selected · ${selection.omitted_count} omitted · Limit ${selection.limit}`,
          `선택 ${selection.selected_count} / 대상 ${selection.eligible_count} · 제외 ${selection.omitted_count} · 제한 ${selection.limit}`)}
      </p>
      <p>{t('Highest scores retained first, including communication status candidates; ties keep the existing IP order. Raw traffic facts are unchanged.', '통신 상태 후보를 포함하여 점수가 높은 후보부터 보존하며, 동점이면 기존 IP 순서를 유지합니다. 원본 트래픽 사실은 변경되지 않습니다.')}</p>
    </div> : coverage === null ? <p className="warning" role="alert" aria-label={t('Unverified detection coverage', '탐지 범위 검증 불가')}>
      {t('Saved coverage could not be verified. Selection counts unknown.', '저장된 탐지 범위를 검증할 수 없습니다. 선택 수 확인 불가.')}
    </p> : <p className="muted">{t('Selection counts unknown', '선택 수 확인 불가')}</p>}
    {limitations.length > 0 && <p className="warning">{limitations.map(code => labels[code]).join(' ')}</p>}
    {sourceWarnings.length > 0 && <p className="warning">{sourceWarnings.join(' ')}</p>}
    <p className="muted">{t('Short windows can miss intermittent activity.', '관측 시간이 짧으면 간헐적 활동을 놓칠 수 있습니다.')}</p>
  </section>;
}
