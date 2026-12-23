import type { ReactNode } from 'react';
import type { Candidate } from './candidate';
import type { Page } from './listData';
import { evidenceLabel } from './detectionLabels';
import { useReportLanguage } from './reportLanguageContext';
import './c2ReviewBrief.css';

const patterns = new Map([
  ['COMMON_DESTINATION', 'Shared destination'], ['NON_WELL_KNOWN_PORT', 'Nonstandard port'],
  ['PERIODIC_BEACON', 'Periodic beacon'], ['SINGLE_HOST_BEACON', 'Single-host beacon'],
  ['ANALYST_PAYLOAD_SIGNATURE', 'Analyst signature match'], ['SYNCHRONIZED_COMMUNICATION', 'Synchronized traffic'],
  ['COMMAND_ATTACK_CORRELATION', 'Command and attack correlation'], ['LOW_VOLUME_PERSISTENCE_RARITY', 'Rare persistent traffic'],
  ['PROTOCOL_PAYLOAD_SIMILARITY', 'Protocol and payload similarity'], ['MULTI_SENSOR_CONTEXT', 'Multiple sensors'],
  ['ML_POPULATION_ANOMALY', 'Population anomaly'], ['TCP_SESSION_QUALITY', 'TCP session quality'],
]);

// Each candidate can support a pattern once. Neither an AI verdict nor workflow state is a signal.
function summarize(items: Candidate[]) {
  const counts = new Map<string, number>();
  let communication = 0, deductions = 0, warned = 0;
  for (const row of items) {
    const signals = Array.isArray(row.evidence) ? row.evidence : [];
    if (row.candidate_kind === 'COMMUNICATION_STATUS') communication++;
    else {
      const types = new Set(signals.map(item => item?.type).filter(type => patterns.has(type)));
      for (const type of types) counts.set(type, (counts.get(type) ?? 0) + 1);
    }
    if (Array.isArray(row.adjustments) && row.adjustments.some(a => typeof a?.points === 'number' && a.points < 0)) deductions++;
    if (signals.some(item => Array.isArray(item?.warnings) && item.warnings.length)) warned++;
  }
  return { top: [...counts].sort((a, b) => b[1] - a[1]).slice(0, 3), communication, deductions, warned };
}

type Props = { jobId: string; page: number; result?: Page<Candidate>; children: ReactNode };
export default function C2ReviewBrief({ jobId, page, result, children }: Props) {
  const ko = useReportLanguage() === 'ko';
  const t = (en: string, korean: string) => ko ? korean : en;
  const rows = result?.items;
  const owned = Array.isArray(rows) && rows.length <= 25 && result?.page === page && rows.every(row => row?.job_id === jobId);
  const { top, communication, deductions, warned } = summarize(owned ? rows : []);
  const names = top.map(([type, n]) => ko ? `${evidenceLabel(type)} · ${n}건` : `${patterns.get(type)} · ${n}`);
  const limits = [
    communication && t(`${communication} communication status only`, `통신 상태 ${communication}건`),
    deductions && t(`${deductions} with deductions`, `감점 근거 ${deductions}건`),
    warned && t(`${warned} with evidence warnings`, `근거 경고 ${warned}건`),
  ].filter(Boolean);
  const empty = result?.total === 0;
  return <div className="c2-review-brief">
    <div><h3>{t('Key patterns', '핵심 패턴')}</h3>{' '}
      {names.length ? <span>{t(`Page ${page} · candidates per pattern: `, `${page}페이지 · 패턴별 후보: `)}{names.join(' / ')}</span>
        : <span>{empty ? t('No retained candidates to summarize.', '요약할 보존 후보가 없습니다.') : t('No verified pattern summary for this page.', '이 페이지에 확인된 패턴 요약이 없습니다.')}</span>}
    </div>
    <div><h3>{t('Counterevidence and uncertainty', '반대 근거와 불확실성')}</h3>{' '}
      {limits.length > 0 && <span>{t('This page: ', '이 페이지: ')}{limits.join(' · ')}. </span>}
      {top.some(([type]) => type === 'PERIODIC_BEACON' || type === 'SINGLE_HOST_BEACON') && t('Routine polling can also be periodic. ', '정상 상태 확인 통신도 주기적일 수 있습니다. ')}
      <span>{t('AI interpretation is separate from these observations.', 'AI 해석은 관측 사실과 구분됩니다.')}</span>
    </div>
    <div className="c2-next-check"><h3>{t('Next check', '다음 확인')}</h3>
      <span>{empty ? t('Check capture gaps and retained flows before reanalysis.', '재분석 전 수집 누락과 보존 Flow를 확인하세요.') : t('Check source hosts, timing and evidence limitations.', '출발 호스트와 시각, 근거의 한계를 확인하세요.')}</span>
      {children}
    </div>
  </div>;
}
