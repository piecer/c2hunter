import type { Job } from './analysis';
import { readTrafficSelection } from './reanalysisTrafficSelection';

function field(value: object, name: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  return descriptor?.enumerable && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
}

export function isSelectedC2Result(job: Job, selectedId: string) {
  if (typeof selectedId !== 'string' || !selectedId || selectedId.trim() !== selectedId
    || field(job, 'id') !== selectedId) return false;
  const status = field(job, 'status');
  const policy = field(job, 'analysis');
  return (status === 'COMPLETED' || status === 'PARTIALLY_COMPLETED')
    && (!('analysis' in job) || (record(policy) && (!('module' in policy) || field(policy, 'module') === 'c2')));
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0);
}

// Missing on old jobs is not the same thing as an inconsistent saved selection.
export function readSelection(job: Job): Job['candidate_selection'] | null {
  if (!('candidate_selection' in job)) return undefined;
  const raw = field(job, 'candidate_selection');
  if (!record(raw) || Reflect.ownKeys(raw).length !== 5) return null;
  const limit = field(raw, 'limit');
  const eligible = field(raw, 'eligible_count');
  const selected = field(raw, 'selected_count');
  const omitted = field(raw, 'omitted_count');
  const truncated = field(raw, 'truncated');
  if (!count(limit) || limit < 1 || limit > 10_000 || !count(eligible) || !count(selected) || !count(omitted)
    || selected !== Math.min(limit, eligible) || eligible - selected !== omitted || truncated !== (omitted > 0)) return null;
  const policy = job.analysis;
  if (policy && 'max_candidates' in policy && field(policy, 'max_candidates') !== limit) return null;
  // Retrospective exclusions can reduce the visible count but never add original winners.
  const visible = field(job, 'candidate_count');
  if ('candidate_count' in job && (!count(visible) || visible > selected)) return null;
  return { limit, eligible_count: eligible, selected_count: selected, omitted_count: omitted, truncated };
}

const warningCodes = [
  'COMMAND_LEGACY_FALLBACK', 'SERVICE_POLICY_APPLIED', 'SERVICE_SCOPE_AMBIGUOUS',
  'SERVICE_SCOPE_FALLBACK', 'TRACE_TRUNCATED',
] as const;
export type PolicyWarning = typeof warningCodes[number];

function readWarnings(raw: unknown): PolicyWarning[] | null {
  if (!Array.isArray(raw) || raw.length > warningCodes.length || Reflect.ownKeys(raw).length !== raw.length + 1) return null;
  const warnings: PolicyWarning[] = [];
  for (let index = 0; index < raw.length; index++) {
    const value = field(raw, String(index));
    const code = warningCodes.find(item => item === value);
    if (!code || (index > 0 && code <= warnings[index - 1])) return null;
    warnings.push(code);
  }
  return warnings.includes('SERVICE_POLICY_APPLIED') && warnings.includes('SERVICE_SCOPE_FALLBACK') ? null : warnings;
}

function setting(policy: Record<string, unknown>, name: string, fallback: unknown) {
  return name in policy ? field(policy, name) : fallback;
}

type Coverage = { selection?: Job['candidate_selection']; scored?: number; warnings: PolicyWarning[] };

/** The controller binds the private trace. Check only its published summary and saved selection. */
export function readCoverage(job: Job): Coverage | null {
  const selection = readSelection(job);
  if (selection === null) return null;
  const policy = job.analysis ?? {};
  const version = setting(policy, 'c2_policy_version', 'legacy');
  const minimum = setting(policy, 'minimum_candidate_score', 0);
  const window = setting(policy, 'command_correlation_window_seconds', 10);
  if (!count(minimum) || minimum > 100 || !count(window) || window < 1 || window > 30
    || typeof setting(policy, 'single_host_detection_enabled', false) !== 'boolean') return null;
  if (version === 'legacy' && !('c2_policy_coverage' in job)) return { selection, warnings: [] };

  const raw = field(job, 'c2_policy_coverage');
  const dataset = field(job, 'dataset_id');
  if (version !== 'service-v1' || !selection || !record(raw) || Reflect.ownKeys(raw).length !== 6
    || typeof dataset !== 'string' || !dataset || dataset.trim() !== dataset
    || setting(policy, 'max_candidates', 100) !== selection.limit || field(raw, 'version') !== version
    || !Object.is(field(raw, 'eligible_count'), selection.eligible_count)
    || !Object.is(field(raw, 'selected_count'), selection.selected_count)) return null;

  const scored = field(raw, 'scored_count');
  const traced = field(raw, 'traced_peer_count');
  const warnings = readWarnings(field(raw, 'warnings'));
  if (!warnings || !count(scored) || !count(traced) || traced > 2048
    || scored < selection.eligible_count || (minimum === 0 && scored !== selection.eligible_count)
    || (warnings.includes('TRACE_TRUNCATED') ? traced !== 0 : scored > traced)) return null;
  return { selection, scored, warnings };
}

/** A reanalysis job's flow_count is the selected subset, not the original source size. */
export function sourceRows(job: Job): { source?: number; selected?: number } | null {
  const rows = field(job, 'flow_count');
  const packets = field(job, 'packet_count');
  if ('flow_count' in job && !count(rows)) return null;
  if (count(rows) && 'packet_count' in job && (!count(packets) || packets < rows)) return null;
  if (!('traffic_selection' in job)) return { source: count(rows) ? rows : undefined };
  try {
    const subset = readTrafficSelection(job);
    if (!subset || !count(subset.source_flow_count) || !count(subset.selected_flow_count)
      || subset.source_packet_count < subset.source_flow_count || subset.selected_packet_count < subset.selected_flow_count) return null;
    return { source: subset.source_flow_count, selected: subset.selected_flow_count };
  } catch {
    return null;
  }
}

function positive(data: unknown, key: string) {
  const value = record(data) && field(data, key);
  return count(value) && value > 0;
}

// Reanalysis can inherit the original delivery state even though its own mode is not LIVE.
export function deliveryLimits(job: Job) {
  const data = field(job, 'capture_delivery');
  const delivery = record(data) && field(data, 'version') === 'capture-delivery-v1'
    && field(data, 'scope') === 'FLOW_DATASET' && job.dataset_id && field(data, 'dataset_id') === job.dataset_id
    ? data : null;
  const status = delivery && field(delivery, 'status');
  const warnings = field(job, 'warnings');
  const partial = status === 'PARTIAL' || (Array.isArray(warnings) && warnings.includes(
    'LIVE_CAPTURE_DELIVERY_PARTIAL: 수집 범위 일부가 빠졌거나 전달 검증을 완료하지 못했습니다.'));
  const unconfirmed = (status !== 'PARTIAL' && status !== 'COMPLETE' && (job.mode === 'LIVE' || 'capture_delivery' in job))
    || (Array.isArray(warnings) && warnings.includes(
      'LIVE_CAPTURE_DELIVERY_UNCONFIRMED: Sensor 전달 완료 증거가 없어 수집 완결성을 확인할 수 없습니다.'));
  const sensors = delivery && field(delivery, 'sensors');
  const quality = field(job, 'capture_quality');
  const limits = {
    partial, unconfirmed, missing: false, uncertainStreams: false,
    incomplete: !partial && !unconfirmed && field(job, 'capture_incomplete') === true,
    loss: positive(quality, 'dropped_packet_count'),
    skew: record(quality) && field(quality, 'clock_skew_detected') === true,
    cut: positive(field(job, 'capture_limit'), 'discarded_packets'),
    skipped: positive(field(job, 'source'), 'skipped_packet_count'),
  };
  if (!Array.isArray(sensors)) return limits;
  for (const sensor of sensors) {
    const streams = record(sensor) && field(sensor, 'streams');
    if (!Array.isArray(streams)) continue;
    for (const stream of streams) {
      if (!record(stream)) continue;
      limits.missing ||= positive(stream, 'missing_sequences');
      limits.uncertainStreams ||= field(stream, 'status') === 'UNCONFIRMED';
      limits.loss ||= ['kernel_drops', 'pcap_drops', 'queue_losses', 'spool_losses'].some(key => positive(stream, key));
    }
  }
  return limits;
}
