import type { ReactNode } from 'react';
import { candidateEvidence, type Candidate, type Evidence } from './candidate';
import { CandidateWorkflowBadge } from './CandidateStatus';
import { adjustmentLabel, evidenceLabel, evidenceWarningLabel } from './detectionLabels';
import { strings } from './listData';
import { useReportLanguage } from './reportLanguageContext';
import { formatBytes, humanize } from './viewFormatting';
import './candidateEvidenceSummary.css';

const warningMeanings: Record<string, [string, string]> = {
  capture_loss_or_asymmetry_possible: ['Capture loss or asymmetric visibility may hide responses.', '캡처 손실이나 비대칭 관측으로 응답을 놓쳤을 수 있습니다.'],
  no_response_is_not_host_unavailable: ['No response does not prove the host is unavailable.', '응답이 보이지 않아도 호스트 장애로 단정할 수 없습니다.'],
  response_correlation_truncated: ['Response correlation reached its retention limit.', '응답 상관 분석이 보존 한도에 도달했습니다.'],
  peer_response_not_observed: ['No peer response observed.', '상대 응답이 관측되지 않았습니다.'],
  handshake_completion_not_observed: ['Handshake completion was not observed.', '연결 수립 완료가 관측되지 않았습니다.'],
  aggregate_response_timing_approximate: ['Response timing is approximate.', '응답 시각은 근삿값입니다.'],
  retry_analysis_incomplete: ['TCP retry analysis was incomplete.', 'TCP 재시도 분석이 불완전합니다.'],
  port_heuristic_only: ['Port alone is a heuristic, not confirmation.', '포트만으로는 확정할 수 없습니다.'],
  payload_only_match_review: ['The registered port was not confirmed. Review other evidence before drawing a conclusion.', '등록 포트와의 일치가 확인되지 않았습니다. 다른 근거도 함께 검토하세요.'],
  structural_match_review: ['Review structural similarity; this is not an exact match.', '정확 일치가 아닌 구조 유사성이므로 검토가 필요합니다.'],
  clock_skew: ['Clock skew may affect timing.', '시계 오차가 시점 비교에 영향을 줄 수 있습니다.'],
  unsupervised_no_ground_truth: ['Unsupervised signal without ground truth.', '정답 데이터가 없는 비지도 분석입니다.'],
  population_relative_signal: ['The signal is relative to this population.', '이번 모집단에 상대적인 신호입니다.'],
};

export function EvidenceWarning({ code, showCode = false }: { code: string; showCode?: boolean }) {
  const language = useReportLanguage();
  const meaning = Object.hasOwn(warningMeanings, code) ? warningMeanings[code][language === 'ko' ? 1 : 0] : evidenceWarningLabel(code);
  return <p className="warning" title={code}>{meaning}{showCode && meaning !== code && <> · <code>{code}</code></>}</p>;
}

// Rank the stored contributions only. The source order is the URL identity and breaks ties.
function strongestPatterns(evidence: Evidence[]) {
  const top: { item: Evidence; index: number; contribution?: number }[] = [];
  evidence.forEach((item, index) => {
    const contribution = Number.isFinite(item.contribution) ? item.contribution : undefined;
    const place = top.findIndex(row => contribution !== undefined && (row.contribution === undefined || contribution > row.contribution));
    if (place < 0 && top.length === 3) return;
    top.splice(place < 0 ? top.length : place, 0, { item, index, contribution });
    if (top.length > 3) top.pop();
  });
  return top;
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function signatureSupport(metrics: Evidence['metrics'], language: 'ko' | 'en') {
  const counts = metrics?.similarity_basis_counts;
  if (metrics?.match_mode !== 'STRUCTURAL' || !counts || typeof counts !== 'object' || Array.isArray(counts)) return '';
  const values = counts as Record<string, unknown>;
  const only = values.SIMHASH ?? 0, prefix = values.PREFIX ?? 0, both = values.PREFIX_AND_SIMHASH ?? 0;
  if (!isCount(only) || !isCount(prefix) || !isCount(both) || only + prefix + both !== metrics.matched_flow_count) return '';
  return language === 'ko' ? ` · SimHash만 ${only}, 접두부만 ${prefix}, 둘 다 ${both}`
    : ` · SimHash only ${only}, prefix only ${prefix}, both ${both}`;
}

function Coverage({ candidate, evidence }: { candidate: Candidate; evidence: Evidence[] }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const title = t('Counterevidence and coverage', '반대 근거 및 관측 한계');
  const reported = candidate.evidence_count;
  const available = Array.isArray(candidate.evidence);
  const mismatch = !available || (reported !== undefined && reported !== evidence.length);
  const reductions = Array.isArray(candidate.adjustments) ? candidate.adjustments.filter(item => Number.isFinite(item.points) && item.points < 0) : [];
  const warnings = new Set<string>();
  for (const item of evidence) for (const code of strings(item.warnings)) warnings.add(code);
  return <section className="candidate-coverage" aria-label={title}>
    <p><strong>{title}</strong> · {t('Saved evidence for this candidate only.', '이 후보에 보존된 근거만 표시합니다.')}</p>
    {mismatch && <p role="alert" className="warning">
      {isCount(reported) ? t(`${reported} reported`, `보고된 근거 ${reported}개`) : t('Evidence count unknown', '보고된 근거 수 확인 불가')} ·{' '}
      {available ? t(`${evidence.length} available`, `현재 ${evidence.length}개 확인 가능`) : t('list unavailable', '목록을 확인할 수 없습니다.')}
    </p>}
    {!mismatch && !evidence.length && <p>{t('No evidence retained.', '보존된 근거가 없습니다.')}</p>}
    {reductions.length > 0 && <p>{t('Saved deductions', '저장된 감점')}: {reductions.map(({ kind, points }) =>
      `${adjustmentLabel(kind, language)} ${points}`
    ).join(' · ')}</p>}
    {Array.from(warnings, code => <EvidenceWarning key={code} code={code}/>)}
  </section>;
}

export default function CandidateEvidenceSummary({ candidate, children }: { candidate: Candidate; children: ReactNode }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const evidence = candidateEvidence(candidate);
  const patterns = strongestPatterns(evidence);
  const verdict = candidate.current_verdict?.verdict;
  const decision = verdict === 'FALSE_POSITIVE' ? t('False positive', '오탐')
    : verdict === 'CONFIRMED_C2' ? t('Confirmed C2', '확정 C2')
    : verdict === 'UNDER_REVIEW' ? t('Under review', '검토 중') : t('Not recorded', '판정 미기록');
  const communication = candidate.candidate_kind === 'COMMUNICATION_STATUS';
  const result = communication ? t('Communication status only', '통신 상태 후보')
    : candidate.candidate_kind === 'C2' ? t('C2 candidate for review', 'C2 검토 후보') : t('Candidate for review', '검토 후보');
  const next = !evidence.length ? t('Next check: Review coverage and warnings in the source analysis.', '다음 확인: 원본 분석에서 관측 범위와 경고를 확인하세요.')
    : communication ? t('Next check: Check capture coverage in both directions before interpreting retries.', '다음 확인: 재시도를 해석하기 전에 양방향 관측 범위를 확인하세요.')
    : t('Next check: Select evidence to review observations and limitations.', '다음 확인: 탐지 근거를 선택하여 관측 사실과 한계를 검토하세요.');
  return <section className="panel compact candidate-evidence-summary" aria-label="Candidate result summary" lang={language}>
    <h2>{t('Rule-based detection', '규칙 기반 탐지')}: <span>{result}</span> <span className={`badge ${candidate.severity.toLowerCase()}`}>{candidate.score} · {candidate.severity}</span></h2>
    <div className="candidate-decision">
      <span>{t('Analyst verdict', '분석가 판정')}: {decision}</span>
      <CandidateWorkflowBadge candidate={candidate}/>
      <span>{t('AI: Check separately. A missing assessment is not a safety verdict.', 'AI: 별도 확인. 미평가는 안전 판정이 아닙니다.')}</span>
    </div>
    <div className="metrics compact">
      <article><strong>{isCount(candidate.flow_count) ? candidate.flow_count : t('Not reported', '기록 없음')}</strong><span>{t('Flows', '흐름')}</span></article>
      <article><strong>{isCount(candidate.packet_count) ? candidate.packet_count : t('Not reported', '기록 없음')}</strong><span>{t('Packets', '패킷')}</span></article>
      <article><strong>{isCount(candidate.byte_count) ? formatBytes(candidate.byte_count) : t('Unknown size', '크기 미기록')}</strong><span>{t('Traffic', '통신량')}</span></article>
      <article><strong>{Array.isArray(candidate.evidence) ? evidence.length : t('Unknown', '확인 불가')}</strong><span>{t('Retained signals', '보존 탐지 신호')}</span></article>
    </div>
    {patterns.length > 0 && <div>
      <strong>{communication ? t('Communication observations, not scored as C2', 'C2 점수에 반영되지 않는 통신 관측')
        : patterns[0].contribution === undefined ? t('Patterns in saved order', '저장 순서로 본 패턴') : t('Top patterns by saved contribution', '주요 패턴 · 저장된 기여도 순')}</strong>
      <ul>{patterns.map(({ item, index, contribution }) => {
        const period = item.metrics?.period_seconds;
        const label = t(humanize(item.type?.toLowerCase()), evidenceLabel(item.type));
        const signature = item.type === 'ANALYST_PAYLOAD_SIGNATURE' ? item.metrics : undefined;
        const mode = signature?.match_mode;
        const weight = signature?.match_weight;
        const match = mode === 'PAYLOAD_ONLY' ? t('Payload only', '페이로드만 일치')
          : mode === 'EXACT' ? t('Exact match', '정확 일치')
          : mode === 'STRUCTURAL' ? t('Structural similarity', '구조 유사') : '';
        return <li key={index}>#{index + 1} · {contribution === undefined ? item.description || label : label}
          {match && ` · ${match}`}
          {match && typeof weight === 'number' && Number.isFinite(weight) && ` ×${weight}`}
          {!communication && contribution !== undefined && ` · ${contribution}`}
          {signatureSupport(signature, language)}
          {typeof period === 'number' && Number.isFinite(period) && period > 0 && ` · ${period}${t(' s', '초')}`}
        </li>;
      })}</ul>
    </div>}
    <Coverage candidate={candidate} evidence={evidence}/>
    {children}
    <p>{next}</p>
  </section>;
}
