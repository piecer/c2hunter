import { strings } from './listData';

export type Evidence = { type: string; detector?: string; version?: string; raw_score?: number; contribution?: number; score?: number; description?: string; hosts?: string[]; sensors?: string[]; first_seen?: string; last_seen?: string; metrics?: Record<string, unknown>; confidence?: number; warnings?: string[] };

export type ScoreAdjustment = { kind: string; points: number; explanation: string };

export type TrafficBucket = { start: string; packets: number; bytes: number; flows: number };

export type CandidateVerdict = { id: string; verdict: 'CONFIRMED_C2' | 'FALSE_POSITIVE' | 'UNDER_REVIEW'; confidence: 'CONFIRMED' | 'LOW' | 'MEDIUM' | 'HIGH'; note: string; created_by: string; created_at: string };

export type CandidateAction = { id: string; verdict_id: string; status: 'PENDING' | 'IN_PROGRESS' | 'COMPLETED'; note: string; created_by: string; created_at: string; completed_at?: string | null };

export type ThreatIntelProvider = { status: 'PENDING' | 'OK' | 'ERROR' | 'AUTH_ERROR' | 'RATE_LIMITED' | 'NOT_CONFIGURED'; malicious?: number; suspicious?: number; harmless?: number; reputation?: number; abuse_confidence_score?: number; country_code?: string | null; total_reports?: number; attribute_count?: number; event_count?: number; matches?: Array<{ event_id?: string }>; error?: string; retry_after?: string };

export type ThreatIntelligence = { ip_address?: string; candidate_ip?: string; fetched_at?: string; status?: 'PENDING' | 'COMPLETED' | 'PARTIAL' | 'FAILED'; origin?: 'AUTO' | 'MANUAL'; providers: Record<string, ThreatIntelProvider>; summary: { malicious?: number; suspicious?: number; harmless?: number; abuse_confidence_score?: number; misp_event_count?: number; country_code?: string | null; network_owner?: string | null } };

export type ThreatIntelAssessment = { status: 'NOT_CHECKED' | 'PENDING' | 'COMPLETED' | 'PARTIAL' | 'FAILED'; signal: 'UNKNOWN' | 'INCOMPLETE' | 'NO_SIGNAL' | 'POSITIVE'; configured_providers: number; successful_providers: number; positive_providers: number; virustotal_malicious: number; virustotal_suspicious: number; abuse_confidence_score: number; misp_event_count: number; fetched_at?: string | null };

export type MispExport = { id: string; event_id: string; candidate_ip: string; attribute_type: 'ip-src'; status: 'EXPORTED' | 'ALREADY_EXPORTED' | 'FAILED'; attribute_id?: string | null; error?: string; created_by: string; created_at: string };

export type Candidate = { id: string; job_id?: string; candidate_ip: string; score: number; severity: string; occurrence_count?: number; duplicate_count?: number; candidate_kind?: 'C2' | 'COMMUNICATION_STATUS'; distinct_internal_hosts?: number; hosts?: string[]; internal_hosts?: string[]; sensors?: string[]; sensor_ids?: string[]; protocols?: string[]; ports?: number[]; domains?: string[]; first_seen?: string; last_seen?: string; evidence?: Evidence[]; evidence_count?: number; adjustments?: ScoreAdjustment[]; traffic_series?: number[]; traffic_buckets?: TrafficBucket[]; related_attack_targets?: string[]; flow_count?: number; packet_count?: number; byte_count?: number; workflow_status?: 'NEEDS_REVIEW' | 'IN_REVIEW' | 'ACTION_REQUIRED' | 'ACTION_IN_PROGRESS' | 'ACTION_COMPLETED' | 'FALSE_POSITIVE'; action_status?: 'NOT_REQUIRED' | CandidateAction['status']; current_verdict?: CandidateVerdict; verdict_history?: CandidateVerdict[]; current_action?: CandidateAction; action_history?: CandidateAction[]; threat_intelligence?: ThreatIntelligence; ti_assessment?: ThreatIntelAssessment; misp_exports?: MispExport[] };

export const candidateHosts = (candidate: Candidate) => strings(candidate.internal_hosts ?? candidate.hosts);

export const candidateSensors = (candidate: Candidate) => strings(candidate.sensor_ids ?? candidate.sensors);

export const candidateEvidence = (candidate: Candidate) => Array.isArray(candidate.evidence) ? candidate.evidence : [];
