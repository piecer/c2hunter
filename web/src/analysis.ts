import type { SelectionSummary } from './C2DiscoverySelection';
import type { BaselineSummary } from './HistoricalReferenceDetails';
import type { NetworkAnomalyReport } from './NetworkAnomalyPanel';
import type { DDoSAttackReport } from './DDoSAttackPanel';

type JobSource = { filename?: string; capture_format?: string; size_bytes?: number; sha256?: string; packet_bytes_retained?: boolean; captured_packet_count?: number; parsed_packet_count?: number; skipped_packet_count?: number; link_types?: number[] };
type JobTransition = { from_status?: string; to_status: string; occurred_at?: string; reason?: string };
type JobProcessing = { phase: string; phase_started_at?: string; updated_at?: string; attempt?: number };
export type Job = {
  c2_observations?: unknown;
  c2_policy_coverage?: unknown;
  traffic_selection?: unknown;
  candidate_selection?: { limit: number; eligible_count: number; selected_count: number; omitted_count: number; truncated: boolean };
  network_anomaly?: NetworkAnomalyReport;
  ddos_attack?: DDoSAttackReport;
  ddos_attack_summary?: Record<string, unknown>;
  id: string;
  dataset_id?: string;
  parent_job_id?: string;
  name: string;
  description?: string;
  status: string;
  mode?: string;
  source_type?: string;
  source?: JobSource;
  processing?: JobProcessing;
  created_at?: string;
  updated_at?: string;
  completed_at?: string;
  start_time?: string;
  end_time?: string;
  sensor_ids?: string[];
  internal_networks?: string[];
  capture?: Record<string, unknown>;
  analysis?: Record<string, unknown>;
  transitions?: JobTransition[];
  progress_percent?: number;
  packet_count?: number;
  flow_count?: number;
  candidate_count?: number;
  warnings?: string[];
  error_code?: string
};

// New controllers send only the count and report headlines. Older controllers
// ignore the view parameter and still return the complete Job fields.
export type HistoryJob = Omit<Job, 'network_anomaly' | 'c2_observations'> & {
  sensor_count?: number;
  network_anomaly?: Partial<Pick<NetworkAnomalyReport, 'summary' | 'warnings'>>;
};

export const terminalStatuses = new Set(['COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED']);

export type DetectorWeights = Record<string, number>;

export const directions = ['INBOUND', 'OUTBOUND', 'BIDIRECTIONAL', 'UNKNOWN'];

export type AIRun = { id: string; analysis_job_id: string; status: string; progress_percent?: number; candidate_count: number; created_at: string; error_code?: string; error_message?: string; discovery_mode?: 'legacy' | 'shadow'; selection_summary?: SelectionSummary; baseline_mode?: 'off' | 'historical'; baseline_summary?: BaselineSummary };
