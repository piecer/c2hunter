import { useState } from 'react';
import type { Job } from './analysis';
import { readC2Observations, type C2Observations } from './c2Observations';
import { useReportLanguage } from './reportLanguageContext';

export default function C2ObservationSummary({ job, selectedId }: { job: Job; selectedId: string }) {
  const language = useReportLanguage();
  if (job.id !== selectedId || job.status !== 'COMPLETED') return null;
  const summary = readC2Observations(job);
  if (summary === undefined) return null;
  if (!summary) return <p role="alert" className="warning">{language === 'ko'
    ? '데이터셋 관측 정보를 검증할 수 없습니다. 페이로드 수를 알 수 없습니다.'
    : 'Dataset observations could not be verified. Payload counts are unknown.'}</p>;
  return <ObservationDisclosure summary={summary}/>;
}

function ObservationDisclosure({ summary: s }: { summary: C2Observations }) {
  const [open, setOpen] = useState(false);
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const title = t('Dataset observations', '데이터셋 관측 정보');
  const known = s.complete + s.sampled;
  const rows = s.rows === 1 ? '1 row' : `${s.rows} rows`;
  const coverage = known > 0
    ? t(`Payload counts known for ${known} of ${rows}`, `전체 ${s.rows}행 중 ${known}행의 페이로드 수 확인`)
    : t(s.rows === 1 ? 'Payload count unknown for the only row' : `Payload counts unknown for all ${rows}`, `전체 ${s.rows}행의 페이로드 수를 알 수 없음`);
  const gaps = [
    s.legacy > 0 && t(`Missing observations: ${s.legacy}`, `관측 정보 누락: ${s.legacy}행`),
    s.unsupported > 0 && t(`Unsupported rows: ${s.unsupported}`, `미지원: ${s.unsupported}행`),
    s.limited > 0 && t(`Budget-limited rows: ${s.limited}`, `관측 한도 도달: ${s.limited}행`),
  ].filter(Boolean);
  return <section aria-label={title} className="c2-observations">
    <details onToggle={event => setOpen(event.currentTarget.open)}>
      <summary><strong>{title}</strong> · {coverage}</summary>
      {open && <>
        <p>{t('All dataset rows, not just the target IP or a candidate. These counts do not affect scores.', '대상 IP나 특정 후보에 한정하지 않고 데이터셋 전체 행을 집계합니다. 점수에 영향을 주지 않습니다.')}</p>
        <p>{t('Packet rows', '단일 패킷 행')}: {s.packet} · {t('Aggregate rows', '집계 행')}: {s.aggregate} · {t('Rows with complete burst data', '버스트 전체 보존 행')}: {s.complete}</p>
        {known > 0 && <p>{t('Known payload packets', '확인된 페이로드 패킷')}: {s.payload_packets} · {t('Retained in bursts', '버스트에 보존된 패킷')}: {s.retained_packets} · {t('Bursts', '버스트')}: {s.bursts}</p>}
        {s.payload_packets > 0 && <>
          <p className="muted">{t('Packet counts include retransmissions. Headers sample only the first payload packet per row, not full messages or sessions.', '패킷 수는 재전송을 포함합니다. 각 행의 첫 페이로드 패킷에서만 헤더를 확인하며, 전체 메시지나 세션 수가 아닙니다.')}</p>
          <p>{t('First-payload header samples', '첫 페이로드 헤더 표본')}: {s.headers} · {t('Incomplete', '불완전')}: {s.incomplete} · {t('Opaque', '식별 불가')}: {s.opaque}</p>
          {s.headers > 0 && <p>
            {t('DNS queries', 'DNS 질의')}: {s.dns_queries} · {t('DNS responses', 'DNS 응답')}: {s.dns_responses} ·{' '}
            {t('HTTP requests', 'HTTP 요청')}: {s.http_requests} · {t('HTTP responses', 'HTTP 응답')}: {s.http_responses} ·{' '}
            TLS ClientHello: {s.tls_clients} · TLS ServerHello: {s.tls_servers}
          </p>}
        </>}
      </>}
    </details>
    {gaps.length > 0 && <p className="warning">
      {known > 0 && <>{t('Dataset payload total unknown', '데이터셋 전체 페이로드 수 확인 불가')} · </>}{gaps.join(' · ')}
    </p>}
    {s.sampled > 0 && <p className="warning">{t(`Sampled rows: ${s.sampled}. Burst timing is incomplete.`, `일부만 보존한 행: ${s.sampled}. 버스트 시각 정보가 불완전합니다.`)}</p>}
  </section>;
}