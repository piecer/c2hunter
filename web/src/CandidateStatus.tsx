import type { Candidate, ThreatIntelAssessment } from './candidate';
import type { WorkflowCounts } from './listData';
import { useReportLanguage } from './reportLanguageContext';

const workflowPresentation = {
  NEEDS_REVIEW: { label: '미분석', description: '분석 필요', className: 'needs-review' },
  IN_REVIEW: { label: '분석 중', description: '분석가 검토 중', className: 'in-review' },
  ACTION_REQUIRED: { label: '조치 필요', description: 'C2 확인 후 대응 필요', className: 'action-required' },
  ACTION_IN_PROGRESS: { label: '조치 중', description: '후속 대응 진행 중', className: 'action-in-progress' },
  ACTION_COMPLETED: { label: '조치 완료', description: '후속 대응 완료', className: 'action-completed' },
  FALSE_POSITIVE: { label: '오탐 처리 완료', description: '오탐 판정 완료', className: 'false-positive' },
} as const;

export function CandidateWorkflowBadge({ candidate }: { candidate: Candidate }) {
  const language = useReportLanguage();
  const english = { NEEDS_REVIEW: 'Needs review', IN_REVIEW: 'In review', ACTION_REQUIRED: 'Action required', ACTION_IN_PROGRESS: 'Action in progress', ACTION_COMPLETED: 'Action completed', FALSE_POSITIVE: 'False positive' };
  const fallback = candidate.current_verdict?.verdict === 'CONFIRMED_C2' ? 'ACTION_REQUIRED' : candidate.current_verdict?.verdict === 'FALSE_POSITIVE' ? 'FALSE_POSITIVE' : candidate.current_verdict?.verdict === 'UNDER_REVIEW' ? 'IN_REVIEW' : 'NEEDS_REVIEW';
  const presentation = workflowPresentation[candidate.workflow_status ?? fallback];
  return <span className={`workflow-badge ${presentation.className}`} title={language === 'ko' ? presentation.description : english[candidate.workflow_status ?? fallback]}>{language === 'ko' ? presentation.label : english[candidate.workflow_status ?? fallback]}</span>;
}

export function CandidateTypeBadge({ candidate }: { candidate: Candidate }) {
  return candidate.candidate_kind === 'COMMUNICATION_STATUS' ? <small>통신 상태 후보</small> : null;
}

export function CandidateThreatIntel({ assessment }: { assessment?: ThreatIntelAssessment }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  if (!assessment || assessment.signal === 'UNKNOWN') return <div className="candidate-ti unknown"><strong>{t('Not checked', '미조회')}</strong><small>{t('No external TI information', '외부 TI 정보 없음')}</small></div>;
  const signals = <div className="ti-signal-row">
    {assessment.misp_event_count > 0 && <span>MISP {assessment.misp_event_count}</span>}
    {(assessment.virustotal_malicious > 0 || assessment.virustotal_suspicious > 0) && <span>VT {assessment.virustotal_malicious}/{assessment.virustotal_suspicious}</span>}
    {assessment.abuse_confidence_score > 0 && <span>Abuse {assessment.abuse_confidence_score}%</span>}
  </div>;
  if (assessment.signal === 'INCOMPLETE') {
    const status = assessment.status === 'PENDING' ? t('Pending', '조회 중') : assessment.status === 'FAILED' ? t('Failed', '조회 실패') : t('Partial', '부분 완료');
    return <div className="candidate-ti incomplete"><strong>{t('Incomplete information', '정보 부족')}</strong><small>{status}</small>{signals}<small>{t(`${assessment.successful_providers}/${assessment.configured_providers} checked · ${assessment.positive_providers} positive`, `${assessment.successful_providers}/${assessment.configured_providers} 조회 · ${assessment.positive_providers}개 양성`)}</small></div>;
  }
  if (assessment.signal === 'NO_SIGNAL') return <div className="candidate-ti no-signal"><strong>{t('No external signal', '외부 신호 없음')}</strong><small>{assessment.successful_providers}/{assessment.configured_providers} {t('checked · Not a safety verdict', '조회 완료 · 안전 판정 아님')}</small></div>;
  return <div className="candidate-ti positive">
    {signals}
    <small>{t(`${assessment.successful_providers}/${assessment.configured_providers} checked · ${assessment.positive_providers} positive`, `${assessment.successful_providers}/${assessment.configured_providers} 조회 · ${assessment.positive_providers}개 양성`)}</small>
  </div>;
}

export function CandidateWorkflowSummary({ counts, onSelect, active }: { counts: WorkflowCounts; active?: string; onSelect?: (workflowStatus: string) => void }) {
  const entries = [
    ['NEEDS_REVIEW', '미분석', counts.needs_review, 'needs-review'],
    ['IN_REVIEW', '분석 중', counts.in_review, 'in-review'],
    ['ACTION_REQUIRED', '조치 필요', counts.action_required, 'action-required'],
    ['ACTION_IN_PROGRESS', '조치 중', counts.action_in_progress ?? 0, 'action-in-progress'],
    ['ACTION_COMPLETED', '조치 완료', counts.action_completed ?? 0, 'action-completed'],
    ['FALSE_POSITIVE', '오탐 처리 완료', counts.false_positive ?? 0, 'false-positive'],
  ] as const;
  return <section className="workflow-summary" aria-label="Candidate 처리 현황">{entries.map(([workflowStatus, label, count, className]) => {
    const content = <><span>{label}</span><strong>{count}</strong></>;
    return onSelect
      ? <button type="button" className={className} key={workflowStatus} aria-pressed={active === workflowStatus} onClick={() => onSelect(workflowStatus)}>{content}</button>
      : <article className={className} key={workflowStatus}>{content}</article>;
  })}</section>;
}
