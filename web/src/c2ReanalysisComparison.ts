import { terminalStatuses, type Job } from './analysis';
import { readCoverage, readSelection } from './c2DetectionCoverage';
import { readTrafficSelection } from './reanalysisTrafficSelection';

function identifier(value: unknown): value is string {
  return typeof value === 'string' && /^[!-~]{1,512}$/.test(value) && value !== '.' && value !== '..';
}

export function canCompare(job: Job) {
  return job.status === 'COMPLETED' && job.analysis?.module === 'c2'
    && identifier(job.id) && identifier(job.dataset_id) && readTrafficSelection(job) !== null;
}

const jobStatuses = new Set([...terminalStatuses, 'CREATED', 'WAITING_FOR_SENSOR', 'CAPTURING', 'UPLOADING', 'INGESTING', 'ANALYZING']);

// Inherited selection metadata is copied by the service. Object key order
// can differ between the creation response and the stored job read.
function trafficScope(job: Job) {
  const selection = readTrafficSelection(job);
  if (!selection) return selection;
  return JSON.stringify(selection, (_, value: unknown) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.entries(value).sort(([a], [b]) => a.localeCompare(b)) : value);
}

export function boundChild(child: Job, parent: Job, requestKey: string) {
  return identifier(child?.id) && child.id !== parent.id && child.parent_job_id === parent.id
    && child.dataset_id === parent.dataset_id && child.analysis?.module === 'c2'
    && (child.mode === undefined || child.mode === 'REANALYSIS') && jobStatuses.has(child.status)
    && (!('idempotency_key' in child) || child.idempotency_key === requestKey)
    && child.analysis.target_ip === parent.analysis?.target_ip
    && trafficScope(child) === trafficScope(parent);
}

export function integer(value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max ? value : undefined;
}

const policyNotes = {
  COMMAND_LEGACY_FALLBACK: ['Legacy command fallback', '기존 명령 검사로 대체'],
  SERVICE_SCOPE_AMBIGUOUS: ['Service scope ambiguous', '서비스 범위 모호'],
  SERVICE_SCOPE_FALLBACK: ['Service scope fallback', '서비스 범위 대체'],
  SERVICE_POLICY_APPLIED: ['Service policy applied', '서비스 정책 적용'],
  TRACE_TRUNCATED: ['Peer trace truncated', '피어 추적 기록 일부 생략'],
} as const;

export function savedCounts(job: Job) {
  // A missing historical summary is different from a contradictory one.
  const coverage = 'c2_policy_coverage' in job ? readCoverage(job) : undefined;
  const selection = coverage === undefined ? readSelection(job) : coverage?.selection;
  const retained = integer(job.candidate_count, 0, integer(job.candidate_selection?.selected_count));
  return {
    scored: coverage?.scored, notes: coverage?.warnings.map(code => ({ code, text: policyNotes[code] })),
    flows: integer(job.flow_count), retained, eligible: selection?.eligible_count,
    selected: selection?.selected_count, omitted: selection?.omitted_count,
    inconsistent: coverage === null || (job.candidate_selection !== undefined && !selection)
      || (job.candidate_count !== undefined && retained === undefined),
  };
}
