export type TrafficSelectionFilters = { include_filters: Record<string, unknown>[]; exclude_filters: Record<string, unknown>[] };
export type ReanalysisTrafficSelection = TrafficSelectionFilters & {
  version: 'reanalysis-traffic-selection-v1'; source_job_id: string; source_dataset_id: string;
  source_flow_count: number; selected_flow_count: number; source_packet_count: number; selected_packet_count: number;
};
export type TrafficReanalysisJob = {
  id: string; status: string; dataset_id?: string; analysis?: Record<string, unknown>;
  traffic_selection?: unknown; flow_count?: number; packet_count?: number;
};
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const token = (value: unknown, maximum: number): value is string => typeof value === 'string' && value.length > 0 && value.length <= maximum && value.trim() === value;
const count = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const groupFields = ['candidate_ip', 'direction', 'protocol', 'port', 'source_port', 'destination_port', 'has_payload'];
function groups(value: unknown): value is Record<string, unknown>[] {
  return Array.isArray(value) && value.length <= 20 && value.every(group => record(group) && Object.keys(group).length > 0 && Object.entries(group).every(([key, item]) => {
    if (!groupFields.includes(key)) return false;
    if (key === 'has_payload') return typeof item === 'boolean';
    if (key === 'direction') return ['INBOUND', 'OUTBOUND', 'BIDIRECTIONAL', 'UNKNOWN'].includes(String(item)) && typeof item === 'string';
    if (key === 'candidate_ip') return token(item, 128);
    if (key === 'protocol') return token(item, 32);
    return count(item) && item <= 65535;
  }));
}
const metadataFields = ['version', 'source_job_id', 'source_dataset_id', 'include_filters', 'exclude_filters', 'source_flow_count', 'selected_flow_count', 'source_packet_count', 'selected_packet_count'];
/** undefined = legacy omission; null = present but unverified (never full input). */
export function readTrafficSelection(job: TrafficReanalysisJob): ReanalysisTrafficSelection | null | undefined {
  const value = job.traffic_selection;
  if (value === undefined) return undefined;
  if (!record(value) || Object.keys(value).length !== metadataFields.length || metadataFields.some(key => !Object.hasOwn(value, key)) ||
    value.version !== 'reanalysis-traffic-selection-v1' || !token(value.source_job_id, 512) || value.source_job_id === job.id ||
    !token(value.source_dataset_id, 512) || value.source_dataset_id !== job.dataset_id ||
    !groups(value.include_filters) || !groups(value.exclude_filters) ||
    !count(value.source_flow_count) || !count(value.selected_flow_count) || value.selected_flow_count > value.source_flow_count ||
    !count(value.source_packet_count) || !count(value.selected_packet_count) || value.selected_packet_count > value.source_packet_count ||
    (job.flow_count !== undefined && job.flow_count !== value.selected_flow_count) ||
    (job.packet_count !== undefined && job.packet_count !== value.selected_packet_count)) return null;
  return value as ReanalysisTrafficSelection;
}
