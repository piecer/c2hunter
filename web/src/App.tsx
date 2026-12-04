import { Fragment, FormEvent, ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, Navigate, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom';
import { api, ApiError } from './api';
import CandidateQueuePreview from './CandidateQueuePreview';
import CandidateQueueTI from './CandidateQueueTI';
import { useCandidateQueueReturn, useCandidateQueueSelection } from './useCandidateQueueSelection';
import { listEnum, listPage, useListReturn, useResultSelection } from './useResultSelection';
import { accountState, captureAuthentication, currentAuthentication, hasAuthentication, hasRole } from './authentication';
import AccountLogin from './AccountLogin';
import AccountHome from './AccountHome';
import AccountNavigation from './AccountNavigation';
import AccountUsers from './AccountUsers';
import AccountAudit from './AccountAudit';
import RoleControl from './RoleControl';
import { AIInvestigationEntry, type InvestigationSelection } from './AIInvestigationPanel';
import { JobInvestigationEntry } from './JobInvestigationPanel';
import NetworkAIInterpretation from './NetworkAIInterpretation';
import AppJobDetailOwner from './AppJobDetailOwner';
import NetworkSourceCapability from './NetworkSourceCapability';
import NetworkAnomalyPanel, { type NetworkAnomalyReport } from './NetworkAnomalyPanel';
import DDoSAttackPanel, { type DDoSAttackReport } from './DDoSAttackPanel';
import { useDDoSSubmission } from './useDDoSSubmission';
import { usePcapSubmission, type PcapInvocation } from './usePcapSubmission';
import DDoSNormalReference from './DDoSNormalReference';
import { ddosReferenceParameters } from './ddosReferenceRequest';
import PcapAttackGuidance, { PcapGuidanceAIScope } from './PcapAttackGuidance';
import DDoSAIInterpretation from './DDoSAIInterpretation';
import ReportLanguageScope, { ReportLanguageSelector } from './ReportLanguage';
import C2DiscoverySelection, { type SelectionSummary } from './C2DiscoverySelection';
import C2AssessmentDetails, { type AIAssessment } from './C2AssessmentDetails';
import HistoricalReferenceInput, { type BaselineReference } from './HistoricalReferenceInput';
import HistoricalReferenceDetails, { type BaselineSummary } from './HistoricalReferenceDetails';
import { historicalAccessDenied, historicalErrorText } from './historicalReferenceErrors';
import { useReportLanguage } from './reportLanguageContext';
import AnalysisConfiguration, { StructuredValue } from './AnalysisConfiguration';
import SingleHostDetectionFields from './SingleHostDetectionFields';
import TrafficReanalysisActions from './TrafficReanalysisActions';
import ReanalysisTrafficScope from './ReanalysisTrafficScope';
import { readTrafficSelection } from './reanalysisTrafficSelection';
import { singleHostEvidenceWarningLabels } from './singleHostEvidenceWarningLabels';
import { runPcapExportLifecycle, type PcapExportLifecycleResult } from './pcapExportLifecycle';
import ResultDetailPanel, { CandidateDeleteConfirmation } from './ResultDetailPanel';
import { useCandidateDetailSelection } from './useCandidateDetailSelection';
import './candidateNavigation.css';
import './styles.css';
import SensorSelection from './SensorSelection';
import { sensorRequiredError } from './sensorRequiredError';
import { useSensorConfigurationDraft } from './useSensorConfigurationDraft';
import { SensorPagination } from './SensorPagination';
import { sensorPagePath } from './sensorPagePath';
import './sensors.css';
import './policyReadFirst.css';
import PolicyPagination from './PolicyPagination';
import { usePolicyPage } from './usePolicyPage';
import PolicyDeletionOwner from './PolicyDeletionOwner';
import { usePolicyDeletion } from './policyDeleteContext';

type WorkflowCounts = { needs_review: number; in_review: number; action_required: number; action_in_progress: number; action_completed: number; false_positive: number; done: number };
type Page<T> = { items: T[]; page?: number; page_size?: number; total?: number; workflow_counts?: WorkflowCounts };
type List<T> = Page<T> | T[];
const items = <T,>(value?: List<T>) => Array.isArray(value) ? value : value?.items ?? [];
const fmt = (value?: string) => value ? new Date(value).toLocaleString() : 'Not reported';
const localDateTimeValue = (value: Date) => {
  const local = new Date(value.getTime() - value.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
};
const nextLocalMinuteValue = (value: Date) => {
  const nextMinute = new Date(value);
  nextMinute.setSeconds(0, 0);
  nextMinute.setMinutes(nextMinute.getMinutes() + 1);
  return localDateTimeValue(nextMinute);
};
const formatBytes = (value?: number) => {
  if (value === undefined) return 'Unknown size';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
};

type CaptureSource = { interface: string; name?: string; direction: string; bpf_filter: string; enabled: boolean; store_pcap?: boolean; status?: string; received_packets?: number; dropped_packets?: number; last_error?: string };
type SensorConfiguration = { version?: number; capture_sources: CaptureSource[]; internal_networks: string[] };
type Sensor = { sensor_id: string; name: string; status?: string; derived_status?: string; last_heartbeat?: string; last_heartbeat_at?: string; interfaces?: CaptureSource[]; observed_interfaces?: CaptureSource[]; capture_sources?: CaptureSource[]; internal_networks?: string[]; config_version?: number; version?: string; agent_version?: string; configuration_version?: number; desired_configuration?: SensorConfiguration; observed_configuration?: SensorConfiguration; cpu_percent?: number; memory_percent?: number; disk_percent?: number; received_packets?: number; dropped_packets?: number; pcap_dropped_packets?: number; last_error?: string };
type Enrollment = { id?: string; enrollment_id?: string; name: string; status: 'PENDING' | 'CLAIMED' | 'EXPIRED' | 'REVOKED'; expires_at: string; created_at?: string; claimed_at?: string; revoked_at?: string; sensor_id?: string };
type EnrollmentSecret = { enrollment_token: string; install_command: string; expires_at: string };
type SensorPCAP = { id: string; sensor_id: string; sensor_name?: string; analysis_job_id?: string | null; filename: string; size_bytes: number; sha256: string; uploaded_at: string };
type JobSource = { filename?: string; capture_format?: string; size_bytes?: number; sha256?: string; packet_bytes_retained?: boolean; captured_packet_count?: number; parsed_packet_count?: number; skipped_packet_count?: number; link_types?: number[] };
type JobTransition = { from_status?: string; to_status: string; occurred_at?: string; reason?: string };
type JobProcessing = { phase: string; phase_started_at?: string; updated_at?: string; attempt?: number };
type Job = { traffic_selection?: unknown; candidate_selection?: { limit: number; eligible_count: number; selected_count: number; omitted_count: number; truncated: boolean }; network_anomaly?: NetworkAnomalyReport; ddos_attack?: DDoSAttackReport; ddos_attack_summary?: Record<string, unknown>; id: string; dataset_id?: string; parent_job_id?: string; name: string; description?: string; status: string; mode?: string; source_type?: string; source?: JobSource; processing?: JobProcessing; created_at?: string; updated_at?: string; completed_at?: string; start_time?: string; end_time?: string; sensor_ids?: string[]; internal_networks?: string[]; capture?: Record<string, unknown>; analysis?: Record<string, unknown>; transitions?: JobTransition[]; progress_percent?: number; packet_count?: number; flow_count?: number; candidate_count?: number; warnings?: string[]; error_code?: string };
type Evidence = { type: string; detector?: string; version?: string; raw_score?: number; contribution?: number; score?: number; description?: string; hosts?: string[]; sensors?: string[]; first_seen?: string; last_seen?: string; metrics?: Record<string, unknown>; confidence?: number; warnings?: string[] };
type ScoreAdjustment = { kind: string; points: number; explanation: string };
type TrafficBucket = { start: string; packets: number; bytes: number; flows: number };
type CandidateVerdict = { id: string; verdict: 'CONFIRMED_C2' | 'FALSE_POSITIVE' | 'UNDER_REVIEW'; confidence: 'CONFIRMED' | 'LOW' | 'MEDIUM' | 'HIGH'; note: string; created_by: string; created_at: string };
type CandidateAction = { id: string; verdict_id: string; status: 'PENDING' | 'IN_PROGRESS' | 'COMPLETED'; note: string; created_by: string; created_at: string; completed_at?: string | null };
type ThreatIntelProvider = { status: 'PENDING' | 'OK' | 'ERROR' | 'AUTH_ERROR' | 'RATE_LIMITED' | 'NOT_CONFIGURED'; malicious?: number; suspicious?: number; harmless?: number; reputation?: number; abuse_confidence_score?: number; country_code?: string | null; total_reports?: number; attribute_count?: number; event_count?: number; matches?: Array<{ event_id?: string }>; error?: string; retry_after?: string };
type ThreatIntelligence = { ip_address?: string; candidate_ip?: string; fetched_at?: string; status?: 'PENDING' | 'COMPLETED' | 'PARTIAL' | 'FAILED'; origin?: 'AUTO' | 'MANUAL'; providers: Record<string, ThreatIntelProvider>; summary: { malicious?: number; suspicious?: number; harmless?: number; abuse_confidence_score?: number; misp_event_count?: number; country_code?: string | null; network_owner?: string | null } };
type ThreatIntelAssessment = { status: 'NOT_CHECKED' | 'PENDING' | 'COMPLETED' | 'PARTIAL' | 'FAILED'; signal: 'UNKNOWN' | 'INCOMPLETE' | 'NO_SIGNAL' | 'POSITIVE'; configured_providers: number; successful_providers: number; positive_providers: number; virustotal_malicious: number; virustotal_suspicious: number; abuse_confidence_score: number; misp_event_count: number; fetched_at?: string | null };
const threatIntelStatusLabel = (threatIntel: ThreatIntelligence) => {
  const prefix = threatIntel.origin === 'AUTO' ? '자동 조회' : '수동 조회';
  if (threatIntel.status === 'PENDING') return `${prefix} 중`;
  if (threatIntel.status === 'PARTIAL') return `${prefix} 부분 완료`;
  if (threatIntel.status === 'FAILED') return `${prefix} 실패`;
  return `${prefix} 완료`;
};
type MispExport = { id: string; event_id: string; candidate_ip: string; attribute_type: 'ip-src'; status: 'EXPORTED' | 'ALREADY_EXPORTED' | 'FAILED'; attribute_id?: string | null; error?: string; created_by: string; created_at: string };
type IntegrationSettings = { version: number; virustotal_enabled: boolean; abuseipdb_enabled: boolean; misp_enabled: boolean; misp_url: string; misp_verify_tls: boolean; threat_intel_timeout_seconds: number; threat_intel_request_delay_seconds: number; abuseipdb_max_age_days: number; abuseipdb_positive_threshold: number; candidate_auto_enrichment_enabled: boolean; candidate_auto_enrichment_limit: number; candidate_auto_enrichment_workers: number; candidate_auto_enrichment_queue_capacity: number; management_event_id: string; management_auto_register: boolean; immediate_action_event_id: string; immediate_action_auto_register: boolean; immediate_action_min_positive_providers: number; updated_by?: string; updated_at?: string };
type Candidate = { id: string; job_id?: string; candidate_ip: string; score: number; severity: string; occurrence_count?: number; duplicate_count?: number; candidate_kind?: 'C2' | 'COMMUNICATION_STATUS'; distinct_internal_hosts?: number; hosts?: string[]; internal_hosts?: string[]; sensors?: string[]; sensor_ids?: string[]; protocols?: string[]; ports?: number[]; domains?: string[]; first_seen?: string; last_seen?: string; evidence?: Evidence[]; evidence_count?: number; adjustments?: ScoreAdjustment[]; traffic_series?: number[]; traffic_buckets?: TrafficBucket[]; related_attack_targets?: string[]; flow_count?: number; packet_count?: number; byte_count?: number; workflow_status?: 'NEEDS_REVIEW' | 'IN_REVIEW' | 'ACTION_REQUIRED' | 'ACTION_IN_PROGRESS' | 'ACTION_COMPLETED' | 'FALSE_POSITIVE'; action_status?: 'NOT_REQUIRED' | CandidateAction['status']; current_verdict?: CandidateVerdict; verdict_history?: CandidateVerdict[]; current_action?: CandidateAction; action_history?: CandidateAction[]; threat_intelligence?: ThreatIntelligence; ti_assessment?: ThreatIntelAssessment; misp_exports?: MispExport[] };

type AIArtifact = { id: string; artifact_type: 'SPLUNK_HUNT' | 'SPLUNK_DETECTION' | 'MISP_DRAFT'; validation_status: string; approved_status: 'PENDING' | 'APPROVED' | 'REJECTED'; content: Record<string, unknown> };
type AIFeedback = { id: string; verdict: 'CONFIRM_C2' | 'CONFIRM_BENIGN' | 'NEED_MORE_DATA' | 'REJECT_EXPLANATION'; corrected_confidence?: number | null; note: string; created_by: string; created_at: string };
type AIRun = { id: string; analysis_job_id: string; status: string; progress_percent?: number; candidate_count: number; created_at: string; error_code?: string; error_message?: string; discovery_mode?: 'legacy' | 'shadow'; selection_summary?: SelectionSummary; baseline_mode?: 'off' | 'historical'; baseline_summary?: BaselineSummary };
type FlowLabel = { id: string; verdict: 'C2' | 'BENIGN'; confidence: 'CONFIRMED' | 'HIGH' | 'MEDIUM'; note: string; created_by?: string; created_at: string };
type FlowRecordReview = { flow_id: string; job_id: string; sensor_id?: string; timestamp: string; source_ip: string; destination_ip: string; source_port?: number; destination_port?: number; internal_ip?: string; external_ip?: string; service_port?: number; protocol: string; direction: string; packet_count?: number; total_bytes?: number; payload_hash?: string; payload_prefix_hash?: string; payload_length?: number; payload_entropy?: number; payload_printable_ratio?: number; payload_simhash?: string; payload_feature_version?: string; has_payload: boolean; current_label?: FlowLabel | null };
type PayloadPreview = { flow_id: string; payload_hex: string; payload_ascii: string; sample_bytes: number; payload_length?: number; truncated: boolean; payload_hash?: string };
type PayloadSignature = { id: string; name: string; description?: string; version: number; enabled: boolean; source_job_id: string; source_flow_id: string; source_label_id: string; protocol?: string; direction?: string; service_port?: number; payload_hash?: string; payload_prefix_hash?: string; payload_length?: number; payload_entropy?: number; payload_printable_ratio?: number; payload_simhash?: string; payload_feature_version?: string; length_tolerance_ratio: number; entropy_tolerance: number; simhash_max_distance: number; created_by?: string; created_at: string; updated_at?: string };
type DetectionCondition = { evidence_type: string; detector: string; contribution: number; weighted_contribution: number; description: string; metrics: Record<string, unknown> };
type DetectionRecommendation = { id?: string; kind: string; detector?: string; current_value?: number; recommended_value?: number; projected_score: number; score_gain: number; rationale: string; risk: string; risk_note: string; reanalysis?: { minimum_candidate_score: number; detector_weights: DetectorWeights } };
type DetectionGuidance = { flow_id: string; candidate_ip: string; initially_detected: boolean; suppressed_by_policy: boolean; current_score: number; minimum_candidate_score: number; score_gap: number; conditions: DetectionCondition[]; adjustments: ScoreAdjustment[]; recommendations: DetectionRecommendation[]; recommended_reanalysis?: { minimum_candidate_score: number; detector_weights: DetectorWeights } | null; warnings: string[] };
type DashboardData = {
  generated_at: string;
  fleet: { total: number; online: number; offline: number; degraded: number; dropped_packets: number };
  analyses: { total: number; active: number; completed_24h: number; failed_24h: number; partially_completed_24h: number; by_status: Record<string, number> };
  candidates: { total: number; communication_status: number; critical: number; high: number; medium: number; low: number; new_24h: number } & WorkflowCounts;
  candidate_trend: Array<{ hour: string; count: number }>;
  priority_candidates: Candidate[];
  recent_analyses: Job[];
  sensor_quality: Array<{ sensor_id: string; name: string; status: string; received_packets: number; dropped_packets: number; drop_rate_percent: number; last_heartbeat_at?: string; last_error?: string }>;
  attention: Array<{ kind: string; severity: string; title: string; detail: string; href: string }>;
};
type AllowEntry = { id: string; type: string; value: string; description?: string; enabled?: boolean; created_at?: string; updated_at?: string; expires_at?: string };
const PCAP_UPLOAD_MAX_BYTES = 500 * 1024 * 1024;
type PcapExportResult = PcapExportLifecycleResult;
const pcapTruncationReasonLabels: Record<string, string> = {
  OUTPUT_BYTE_LIMIT: 'output byte limit reached',
  SOURCE_BYTE_LIMIT: 'source scan byte limit reached',
  SOURCE_PACKET_LIMIT: 'source scan packet limit reached',
};
const pcapDownloadNotice = (exported: PcapExportResult, label: 'filtered capture' | 'candidate PCAP') => {
  const matchedPackets = exported.matched_packet_count ?? 0;
  const exportedPackets = exported.exported_packet_count ?? matchedPackets;
  if (!exported.truncated) {
    const title = label === 'filtered capture' ? 'Filtered capture' : 'Candidate PCAP';
    return `${title} downloaded (${exportedPackets} packets).`;
  }
  const reasons = (exported.truncation_reasons ?? []).map(reason => pcapTruncationReasonLabels[reason] ?? reason).join(', ');
  const sourceOmission = exported.omitted_source_capture_count
    ? `, ${exported.omitted_source_capture_count} source capture(s) omitted`
    : '';
  return `Partial ${label} downloaded (${exportedPackets} of ${matchedPackets} matched packets; ${reasons || 'configured limit reached'}${sourceOmission}).`;
};
type DetectorWeights = Record<string, number>;
type DetectorWeightPreset = { id: string; name: string; description?: string; detector_weights: DetectorWeights; is_default: boolean };
const detectorDefinitions = [
  ['common_destination', '공통 목적지', '여러 내부 호스트가 같은 외부 목적지와 통신하는 패턴'],
  ['non_well_known_port', '비표준 포트', '높은 서비스 포트를 반복 사용하는 외부 통신'],
  ['periodic_beacon', '주기 통신', '일정한 간격으로 반복되는 비콘 통신'],
  ['single_host_composite_beacon', '단일 호스트 비콘', '한 호스트에서 지속되는 안정적인 저용량 비콘'],
  ['analyst_payload_signature', '분석가 페이로드 서명', '분석가가 확인한 악성 페이로드와의 일치'],
  ['synchronized_communication', '동기화 통신', '여러 호스트가 비슷한 시점에 반복 통신하는 패턴'],
  ['command_attack_correlation', '명령·공격 연관성', '명령 통신 이후 발생한 공격 활동의 연관성'],
  ['persistence_rarity', '희소 지속 통신', '드문 외부 대상과 장기간 유지되는 저용량 통신'],
  ['protocol_similarity', '프로토콜 유사성', '여러 호스트가 공유하는 프로토콜·페이로드 특성'],
  ['multi_sensor_context', '다중 센서 관측', '여러 센서에서 독립적으로 관측된 외부 대상'],
  ['ml_population_anomaly', '모집단 이상', '동일 분석의 다른 후보와 비교해 이례적인 통신 특성'],
  ['tcp_session_quality', 'TCP 세션 품질', '내부 SYN 시작 또는 실제 ACK 기반 세션 성립을 확인'],
] as const;
const detectorLabels = {
  ...Object.fromEntries(detectorDefinitions.map(([name, label]) => [name, `${label} 탐지기`])),
  tcp_communication_attempt: 'TCP 통신 재시도 탐지기',
} as Record<string, string>;
const evidenceLabels: Record<string, string> = {
  COMMON_DESTINATION: '공통 목적지',
  NON_WELL_KNOWN_PORT: '비표준 포트 사용',
  PERIODIC_BEACON: '주기적 비콘',
  SINGLE_HOST_BEACON: '단일 호스트 비콘',
  ANALYST_PAYLOAD_SIGNATURE: '분석가 페이로드 서명 일치',
  SYNCHRONIZED_COMMUNICATION: '동기화 통신',
  COMMAND_ATTACK_CORRELATION: '명령·공격 연관성',
  LOW_VOLUME_PERSISTENCE_RARITY: '희소 저용량 지속 통신',
  PROTOCOL_PAYLOAD_SIMILARITY: '프로토콜·페이로드 유사성',
  MULTI_SENSOR_CONTEXT: '다중 센서 관측',
  ML_POPULATION_ANOMALY: '모집단 이상',
  TCP_SESSION_QUALITY: 'TCP 세션 품질',
  TCP_COMMUNICATION_ATTEMPT_PATTERN: 'TCP 통신 재시도 패턴',
  TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE: 'TCP 재시도 분석 불완전',
};
const metricLabels: Record<string, string> = {
  detection_scope: '탐지 범위',
  reason: '분석 제한 사유',
  outcome: '통신 결과',
  syn_transmission_count: 'SYN 전송 수',
  retransmission_count: '재전송 수',
  distinct_initial_sequence_count: '고유 초기 시퀀스 수',
  retry_intervals_ms: '재시도 간격(ms)',
  base_interval_ms: '기준 간격(ms)',
  response_timing_approximate: '응답 시각 근사',
  internal_host: '내부 호스트',
  internal_port: '내부 포트',
  outbound_initiated_connections: '내부 시작 연결 수',
  established_connections: '성립된 연결 수',
  qualified_tcp_connections: '검증된 TCP 연결 수',
  scan_suppressed_connections: '스캔 억제 연결 수',
  action: '처리 방식', affected_hosts: '영향 호스트', analyst_confirmed: '분석가 확인', anomaly_score: '이상 점수', attack_target: '공격 대상', autocorrelation: '자기상관', available_feature_count: '사용 가능 특성 수', average_packets: '평균 패킷 수', baseline_population: '기준 모집단', cdn_cloud: 'CDN·클라우드 여부', coefficient_of_variation: '변동계수', command_size: '명령 크기', comparable_features: '비교 가능 특성', comparisons: '비교 결과', connections: '연결 수', connections_per_host: '호스트당 연결 수', destination_stability: '목적지 안정성', directional_feature_count: '방향별 특성 수', directional_z_score: '방향별 Z 점수', directional_z_scores: '방향별 Z 점수 목록', distinct_domains: '고유 도메인 수', distinct_hosts: '고유 호스트 수', distinct_sensors: '고유 센서 수', domain_diversity: '도메인 다양성', domain_diversity_ratio: '도메인 다양성 비율', dominant_feature_ratio: '주요 특성 비율', dominant_port: '주요 포트', dominant_port_ratio: '주요 포트 비율', duration_seconds: '지속 시간(초)', entropy_difference: '엔트로피 차이', entropy_tolerance: '엔트로피 허용치', event_count: '이벤트 수', feature: '특성', feature_vector: '특성 벡터', feature_z_floor: '특성 Z 점수 하한', fingerprint_ratio: '지문 일치 비율', fingerprint_stability: '지문 안정성', flow_payload_hashes: '흐름 페이로드 해시', increase_ratio: '증가 비율', independent_hosts: '독립 호스트 수', interval_cv: '통신 간격 변동계수', jitter_ratio: '지터 비율', length_difference: '길이 차이', length_tolerance: '길이 허용치', match_mode: '일치 방식', matched_flow_count: '일치 흐름 수', matched_payload_hash: '일치 페이로드 해시', matched_payload_position: '일치 페이로드 위치', matching_hosts: '일치 호스트 수', minimum_feature_population: '최소 특성 모집단', non_well_known_ratio: '비표준 포트 비율', observation_count: '관측 수', observed_flow_count: '관측 흐름 수', observed_spread: '관측 분산', payload_hash: '페이로드 해시', payload_stability: '페이로드 안정성', period_seconds: '주기(초)', population_size: '모집단 크기', port_stability: '포트 안정성', prefix_match: '접두부 일치', public_dns_ntp: '공용 DNS·NTP 여부', rarity: '희소도', raw_z_scores: '원시 Z 점수', repetition_count: '반복 횟수', sample_count: '표본 수', service_port: '서비스 포트', service_ports: '서비스 포트 목록', signature_id: '서명 ID', signature_name: '서명 이름', signature_version: '서명 버전', simhash_distance: 'SimHash 거리', simhash_max_distance: 'SimHash 최대 거리', size_coefficient_of_variation: '크기 변동계수', size_cv: '크기 변동계수', size_similarity: '크기 유사도', synchronized_hosts: '동기화 호스트 수', target_port: '대상 포트', target_protocol: '대상 프로토콜', timestamp_tolerance_seconds: '시각 허용 범위(초)', top_contributing_features: '주요 기여 특성', well_known_port_max: '표준 포트 상한', window_seconds: '관측 구간(초)', z_threshold: 'Z 점수 임계값',
};

const adjustmentLabels: Record<string, string> = { SINGLE_HOST_HUNTING_MODE: '단일 호스트 탐지 모드', SINGLE_HOST: '단일 호스트 감점', LOW_SAMPLE: '표본 부족 감점', PUBLIC_DNS_NTP: '공용 DNS·NTP 감점', CDN_CLOUD: 'CDN·클라우드 감점', HIGH_VOLUME: '대용량 통신 감점', HIGH_VOLUME_TCP_SESSION: '대용량 TCP 세션 감점' };
const evidenceLabel = (type?: string) => type ? evidenceLabels[type] ?? '사용자 정의 탐지 근거' : '탐지 근거';
const detectorLabel = (name?: string) => name ? detectorLabels[name] ?? '사용자 정의 탐지기' : '알 수 없는 탐지기';
const metricLabel = (name: string) => metricLabels[name] ?? humanize(name);
const evidenceWarningLabel = (warning: string) => Object.hasOwn(singleHostEvidenceWarningLabels, warning) ? singleHostEvidenceWarningLabels[warning].join(' / ') : warning;

const adjustmentLabel = (value: unknown) => {
  const kind = String(value ?? '');
  return kind.startsWith('DETECTOR_WEIGHT_') ? `${evidenceLabel(kind.replace('DETECTOR_WEIGHT_', ''))} 가중치` : adjustmentLabels[kind] ?? '점수 조정';
};
const localizedMetricValue = (value: unknown) => {
  const labels: Record<string, string> = { EXACT: '정확 일치', STRUCTURAL: '구조 유사', FIRST: '첫 페이로드', LAST: '마지막 페이로드', NO_COMPLETION_OBSERVED: '세션 성립 미관찰', REFUSED_OR_RESET_OBSERVED: 'RST 응답 관찰', PEER_RESPONSE_OBSERVED: 'Peer 응답 관찰', LOCAL_ACK_OBSERVED: 'Local ACK 관찰', ESTABLISHED_OBSERVED: '세션 성립 관찰', SYN_TRANSMISSION_OBSERVATIONS: 'SYN 전송 관측', observation_budget_exceeded: '관측 예산 초과', episode_budget_exceeded: '에피소드 예산 초과', candidate_evidence_budget_exceeded: '후보 evidence 예산 초과', analysis_evidence_budget_exceeded: '분석 evidence 예산 초과', alert: '경고', monitor: '관찰', HIGH: '높음', LOW: '낮음' };
  return typeof value === 'string' && labels[value] ? labels[value] : formatValue(value);
};
const MetricValue = ({ name, value }: { name: string; value: unknown }) =>
  typeof value === 'object' && value !== null
    ? <StructuredValue value={value} field={name}/>
    : <>{name === 'detection_scope' && value === 'HOST' ? '호스트별 검사' : localizedMetricValue(value)}</>;

const isCompactEvidenceMetric = (value: unknown) => {
  if (value === null || typeof value !== 'object') return true;
  return Array.isArray(value)
    && value.length <= 3
    && value.every(item => item === null || typeof item !== 'object');
};

function EvidenceMetric({ name, value }: { name: string; value: unknown }) {
  return <span title={name}><b>{metricLabel(name)}</b><span className="metric-output"><MetricValue name={name} value={value}/></span></span>;
}

function EvidenceMetricDetail({ name, value }: { name: string; value: unknown }) {
  const [page, setPage] = useState(0);
  const values = Array.isArray(value) ? value : [value];
  return <div className="metric-detail"><h3>{metricLabel(name)}</h3><code>{name}</code>
    {values.slice(page * 20, (page + 1) * 20).map((item, index) => <div key={index}>{typeof item === 'object' && item !== null && (Array.isArray(item) || Object.keys(item).length > 20 || Object.values(item).some(child => child !== null && typeof child === 'object')) ? <pre>{JSON.stringify(item, null, 2)}</pre> : <StructuredValue value={item} field={name}/>}</div>)}
    {Array.isArray(value) && <div className="pagination"><span>Values {values.length ? page * 20 + 1 : 0}–{Math.min((page + 1) * 20, values.length)} of {values.length}</span><button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous metric values</button><button type="button" disabled={(page + 1) * 20 >= values.length} onClick={() => setPage(page + 1)}>Next metric values</button></div>}
  </div>;
}

function EvidenceMetrics({ metrics }: { metrics: Record<string, unknown> }) {
  const [open, setOpen] = useState(false);
  const [selectedMetric, setSelectedMetric] = useState('');
  const entries = Object.entries(metrics);
  const summary = entries.filter(([, value]) => isCompactEvidenceMetric(value)).slice(0, 4);
  const summaryKeys = new Set(summary.map(([name]) => name));
  const details = entries.filter(([name]) => !summaryKeys.has(name));
  return <div className="evidence-metrics">
    {summary.map(([name, value]) => <EvidenceMetric key={name} name={name} value={value}/>) }
    {details.length > 0 && <details className="evidence-metric-details" onToggle={event => setOpen(event.currentTarget.open)}>
      <summary>상세 지표 {details.length}개 더 보기</summary>
      {open && <div className="evidence-metrics-expanded">
        <label>상세 지표 선택<select value={details.some(([name]) => name === selectedMetric) ? selectedMetric : details[0][0]} onChange={event => setSelectedMetric(event.target.value)}>{details.map(([name]) => <option key={name} value={name}>{metricLabel(name)} · {name}</option>)}</select></label>
        {details.filter(([name], index) => details.some(([key]) => key === selectedMetric) ? name === selectedMetric : index === 0).map(([name, value]) => <EvidenceMetricDetail key={name} name={name} value={value}/>)}
      </div>}
    </details>}
  </div>;
}
const defaultDetectorWeights = Object.fromEntries(detectorDefinitions.map(([name]) => [name, 1])) as DetectorWeights;
const serviceNoiseDetectorWeights = {
  ...defaultDetectorWeights,
  common_destination: 0.25,
  synchronized_communication: 0.5,
  protocol_similarity: 0.5,
  multi_sensor_context: 0.5,
  ml_population_anomaly: 0.5,
};
const normalizedDetectorWeights = (weights?: DetectorWeights): DetectorWeights => detectorDefinitions.reduce<DetectorWeights>((result, [name]) => {
  const value = weights?.[name];
  result[name] = typeof value === 'number' && value >= 0 && value <= 2 ? value : 1;
  return result;
}, {});
const sensorStatus = (sensor: Sensor) => sensor.status ?? sensor.derived_status ?? 'OFFLINE';
let idempotencySequence = 0;
const idempotencyKey = () => {
  idempotencySequence += 1;
  const randomPart = globalThis.crypto?.randomUUID?.() ?? `${idempotencySequence}-${Math.random().toString(36).slice(2)}`;
  return `${Date.now()}-${randomPart}`;
};
const terminalStatuses = new Set(['COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED']);
const strings = (value?: string[]) => Array.isArray(value) ? value : [];
const numbers = (value?: number[]) => Array.isArray(value) ? value : [];
const candidateHosts = (candidate: Candidate) => strings(candidate.internal_hosts ?? candidate.hosts);
const candidateSensors = (candidate: Candidate) => strings(candidate.sensor_ids ?? candidate.sensors);
const candidateEvidence = (candidate: Candidate) => Array.isArray(candidate.evidence) ? candidate.evidence : [];
const humanize = (value: unknown) => String(value ?? '').replace(/_/g, ' ').replace(/\b\w/g, letter => letter.toUpperCase());
const formatValue = (value: unknown): string => {
  if (value === null || value === undefined || value === '') return 'Not reported';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') return Number.isInteger(value) ? value.toLocaleString() : value.toFixed(3).replace(/0+$/, '').replace(/\.$/, '');
  if (Array.isArray(value)) return value.length ? value.map(formatValue).join(', ') : 'None';
  if (typeof value === 'object') {
    const fields = Object.entries(value).map(([key, nested]) => `${humanize(key)}: ${formatValue(nested)}`);
    return fields.length ? fields.join(' · ') : 'None';
  }
  return String(value);
};

function DetectorWeightFields({ weights, setWeights, applyDefault = true, enabled = true }: { weights: DetectorWeights; setWeights: (value: DetectorWeights) => void; applyDefault?: boolean; enabled?: boolean }) {
  const queryClient = useQueryClient();
  const presets = useQuery<List<DetectorWeightPreset>, Error>({ queryKey: ['detector-weight-presets'], queryFn: () => api.get('/detector-weight-presets'), enabled });
  const [selectedPreset, setSelectedPreset] = useState('');
  const [presetName, setPresetName] = useState('');
  const [saveAsDefault, setSaveAsDefault] = useState(false);
  const [isExplicit, setIsExplicit] = useState(false);
  const appliedDefault = useRef(false);
  const markExplicit = () => { appliedDefault.current = true; setIsExplicit(true); };
  const savePreset = useMutation<DetectorWeightPreset, Error, { name: string; detector_weights: DetectorWeights; set_as_default: boolean }>({
    mutationFn: body => api.post('/detector-weight-presets', body),
    onSuccess: preset => {
      setPresetName(''); setSaveAsDefault(false); setSelectedPreset(preset.id);
      queryClient.invalidateQueries({ queryKey: ['detector-weight-presets'] });
    },
  });
  const setDefaultPreset = useMutation<DetectorWeightPreset, Error, string>({
    mutationFn: presetId => api.patch(`/detector-weight-presets/${presetId}`, { set_as_default: true }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['detector-weight-presets'] }),
  });
  useEffect(() => {
    if (!enabled || !applyDefault || appliedDefault.current || !presets.data) return;
    appliedDefault.current = true;
    const preset = items(presets.data).find(item => item.is_default);
    if (preset) { setSelectedPreset(preset.id); setWeights(normalizedDetectorWeights(preset.detector_weights)); }
  }, [enabled, applyDefault, presets.data, setWeights]);
  const selectPreset = (presetId: string) => {
    markExplicit();
    setSelectedPreset(presetId);
    const preset = items(presets.data).find(item => item.id === presetId);
    if (preset) setWeights(normalizedDetectorWeights(preset.detector_weights));
  };
  return <fieldset className="detector-weights">{isExplicit && <input type="hidden" name="detector_weights_explicit" value="true"/>}<legend>탐지 점수 가중치</legend><p className="muted">0은 점수 반영 안 함, 1은 기본값, 2는 두 배 반영을 뜻합니다. 탐지 근거는 감사 목적으로 계속 표시됩니다.</p>{presets.error && <p aria-live="polite" className="error-text">프리셋 불러오기 실패: {presets.error.message}</p>}<div className="grid"><label>저장된 탐지 가중치 프리셋<select value={selectedPreset} onChange={event => selectPreset(event.target.value)}><option value="">사용자 지정 가중치</option>{items(presets.data).map(preset => <option key={preset.id} value={preset.id}>{preset.name}{preset.is_default ? ' (기본)' : ''}</option>)}</select></label><label>새 프리셋 이름<input value={presetName} maxLength={200} onChange={event => setPresetName(event.target.value)}/></label><label className="check"><input type="checkbox" checked={saveAsDefault} onChange={event => setSaveAsDefault(event.target.checked)}/>기본 프리셋으로 저장</label></div><div className="actions"><button type="button" className="secondary" onClick={() => { markExplicit(); setSelectedPreset(''); setWeights({ ...defaultDetectorWeights }); }}>탐지 가중치 초기화</button><button type="button" className="secondary" onClick={() => { markExplicit(); setSelectedPreset(''); setWeights({ ...serviceNoiseDetectorWeights }); }}>대형 서비스 노이즈 줄이기</button><RoleControl minimum="ADMIN"><button type="button" className="secondary" disabled={!presetName.trim() || savePreset.isPending} onClick={() => savePreset.mutate({ name: presetName.trim(), detector_weights: weights, set_as_default: saveAsDefault })}>현재 가중치 저장</button></RoleControl><RoleControl minimum="ADMIN"><button type="button" className="secondary" disabled={!selectedPreset || setDefaultPreset.isPending} onClick={() => setDefaultPreset.mutate(selectedPreset)}>선택 프리셋을 기본값으로</button></RoleControl></div>{(savePreset.error || setDefaultPreset.error) && <p role="alert" className="error-text">{(savePreset.error || setDefaultPreset.error)?.message}</p>}<div className="weight-grid">{detectorDefinitions.map(([name, label, description]) => <label key={name}><span>{label}<small>{description}</small></span><input name={`weight_${name}`} aria-label={`${label} 가중치`} type="number" min="0" max="2" step="0.05" value={weights[name] ?? 1} onChange={event => { markExplicit(); setSelectedPreset(''); setWeights({ ...weights, [name]: Number(event.target.value) }); }}/></label>)}</div></fieldset>;
}

function AsyncState<T>({ query, children, empty }: { query: ReturnType<typeof useQuery<T, Error>>; children: (data: T) => ReactNode; empty?: (data: T) => boolean }) {
  if (query.isLoading) return <div className="state state-card loading" role="status" aria-live="polite"><span className="spinner"/><span><strong>데이터를 불러오는 중입니다</strong><small>최신 운영 정보를 확인하고 있습니다.</small></span></div>;
  if (query.isError) return <div className="state state-card error" role="alert"><span className="state-icon" aria-hidden="true">!</span><span><strong>데이터를 불러오지 못했습니다</strong><small>{query.error.message}</small></span><button type="button" onClick={() => query.refetch()}>다시 시도</button></div>;
  if (query.data && empty?.(query.data)) return <div className="state state-card empty"><span className="state-icon" aria-hidden="true">—</span><span><strong>표시할 데이터가 없습니다</strong><small>새 데이터가 수집되면 이 화면에 표시됩니다.</small></span></div>;
  return query.data ? <>{children(query.data)}</> : null;
}

function Shell({ children }: { children: ReactNode }) {
  const forced = captureAuthentication().user?.must_change_password;
  const [navigationOpen, setNavigationOpen] = useState(false);
  const navigationButton = useRef<HTMLButtonElement>(null);
  return <div className="shell"><a className="skip-to-content" href="#main-content">본문으로 건너뛰기 / Skip to content</a><aside onKeyDown={event => { if (event.key === 'Escape' && navigationOpen) { setNavigationOpen(false); navigationButton.current?.focus(); } }}>
    <div className="brand"><span className="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M9 5 3 12l6 7M15 5l6 7-6 7M14 9l-4 6" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/></svg></span><span className="brand-name">C2<span>Hunter</span></span></div>
    <button ref={navigationButton} type="button" className="navigation-toggle secondary" aria-expanded={navigationOpen} aria-controls="shell-navigation" onClick={() => setNavigationOpen(!navigationOpen)}>메뉴 / Menu</button>
    <div id="shell-navigation" className={`shell-navigation${navigationOpen ? ' is-open' : ''}`} onClick={event => { if ((event.target as HTMLElement).closest('a')) { setNavigationOpen(false); if (window.matchMedia('(max-width: 800px)').matches) navigationButton.current?.focus(); } }}>
      {!forced && <><nav aria-label="Primary">
        <h2 className="navigation-label">분석 / Analysis</h2>
        <NavLink end to="/">Dashboard</NavLink><NavLink to="/candidates">Candidates</NavLink><NavLink to="/analyses">Analysis history</NavLink>{hasRole('ANALYST') && <NavLink className="nav-child" to="/analyses/new">New analysis</NavLink>}{hasRole('ANALYST') && <NavLink className="nav-child" to="/analyses/upload">Upload PCAP</NavLink>}<NavLink to="/sensor-pcaps">Sensor PCAPs</NavLink>
      </nav>
      <nav aria-label="Management">
        <h2 className="navigation-label">관리 / Management</h2>
        <NavLink to="/sensors">Sensors</NavLink><NavLink to="/external-sensors">External sensors</NavLink>{hasRole('ADMIN') && <NavLink className="nav-child" to="/external-sensors/enroll">Enroll sensor</NavLink>}<NavLink to="/payload-signatures">Payload signatures</NavLink><NavLink to="/allowlist">Allowlist</NavLink>{hasRole('ADMIN') && <NavLink to="/settings/integrations">Integration settings</NavLink>}
      </nav>
      </>}<AccountNavigation/>
    </div>
  </aside><main id="main-content" className="content" tabIndex={-1}><PolicyDeletionOwner>{children}</PolicyDeletionOwner></main></div>;
}

function Dashboard() {
  const query = useQuery<DashboardData, Error>({
    queryKey: ['dashboard'],
    queryFn: () => api.get('/dashboard'),
    refetchInterval: 30_000,
  });
  return <>
<header className="header-actions dashboard-header">
<div>
<p className="eyebrow">OPERATIONS OVERVIEW</p>
<h1>Dashboard</h1>
<p className="muted">센서 상태와 탐지 결과를 한눈에 확인하고 우선 조사 대상을 바로 처리합니다.</p>
</div>
<div className="actions">
{hasRole('ANALYST') && <Link className="button-link secondary-link" to="/analyses/upload">PCAP 업로드</Link>}
{hasRole('ANALYST') && <Link className="button-link" to="/analyses/new">새 분석</Link>}
</div>
</header>
<AsyncState query={query}>{d => <div className="dashboard">
<p className="dashboard-updated">마지막 집계 <time dateTime={d.generated_at}>{fmt(d.generated_at)}</time> · 30초마다 자동 갱신</p>
<section className="dashboard-trust" aria-labelledby="dashboard-trust-heading">
<h2 id="dashboard-trust-heading">집계 범위 및 수집 제한</h2>
<p>
<Link to="/sensors">오프라인 {d.fleet.offline} · 성능 저하 {d.fleet.degraded} · 누락 패킷 {d.fleet.dropped_packets.toLocaleString()}</Link> (전체 센서 누적 보고값)</p>
<p>
<Link to="/analyses">최근 24시간 부분 완료 {d.analyses.partially_completed_24h}건 · 실패 {d.analyses.failed_24h}건</Link>
</p>
<p className="muted">집계 시각은 개별 관측의 최신성을 보장하지 않습니다. 후보의 마지막 관측과 센서 heartbeat를 함께 확인하세요.</p>
</section>
<section className="dashboard-action-grid">
<article className="panel dashboard-review-panel">
<div className="section-heading">
<div>
<p className="eyebrow">REVIEW QUEUE</p>
<h2>분석 및 조치 필요 후보</h2>
</div>
<span className="queue-summary">분석 필요 {d.candidates.needs_review} · 분석 중 {d.candidates.in_review} · 조치 필요 {d.candidates.action_required}</span>
<Link to="/candidates">후보 목록</Link>
</div>{d.priority_candidates.length ? <ul className="dashboard-list candidates" aria-label="분석 및 조치 필요 후보">{d.priority_candidates.map(candidate => <li key={candidate.id}>
<Link to={`/candidates/${candidate.id}`}>
<span className={`badge ${candidate.severity.toLowerCase()}`}>{candidate.severity}</span>
<strong>{candidate.candidate_ip}</strong>
<small className="dashboard-workflow">{candidate.workflow_status ? <CandidateWorkflowBadge candidate={candidate}/> : '처리 상태 미보고'}</small>
<small>점수 {candidate.score} · 근거 {candidate.evidence_count ?? candidate.evidence?.length ?? 0}개 · 마지막 관측 {fmt(candidate.last_seen)}</small>
</Link>
</li>)}</ul> : <div className="state compact-state">분석이 필요한 Candidate가 없습니다.</div>}</article>
<article className="panel attention-panel">
<div className="section-heading">
<div>
<p className="eyebrow">ACTION QUEUE</p>
<h2>지금 확인할 항목</h2>
</div>
<strong>{d.attention.length}</strong>
</div>{d.attention.length ? <ul className="dashboard-list">{d.attention.map((item, index) => <li key={`${item.kind}-${item.href}-${index}`}>
<Link to={item.href}>
<span className={`badge ${item.severity.toLowerCase()}`}>{item.severity}</span>
<strong>{item.title}</strong>
<small>{item.detail}</small>
</Link>
</li>)}</ul> : <div className="state compact-state">즉시 확인할 운영 경고가 없습니다.</div>}</article>
</section>
<section className="dashboard-overview-grid dashboard-operations">
<article className="panel">
<div className="section-heading">
<div>
<p className="eyebrow">PIPELINE</p>
<h2>분석 파이프라인</h2>
</div>
<Link to="/analyses">전체 상태 보기</Link>
</div>
<div className="pipeline-status-grid">{([['WAITING_FOR_SENSOR', '센서 대기'], ['CAPTURING', '캡처'], ['UPLOADING', '업로드'], ['INGESTING', '적재'], ['ANALYZING', '분석']] as const).map(([status, label]) => <div key={status}>
<span>{label}</span>
<strong>{d.analyses.by_status[status] ?? 0}</strong>
</div>)}</div>
<p className="muted">최근 24시간 부분 완료 {d.analyses.partially_completed_24h}건 · 실패 {d.analyses.failed_24h}건</p>
</article>
<article className="panel">
<div className="section-heading">
<div>
<p className="eyebrow">COLLECTION QUALITY</p>
<h2>센서 수집 품질</h2>
</div>
<Link to="/sensors">전체 센서 보기</Link>
</div>{d.sensor_quality.length ? <ul className="dashboard-list">{d.sensor_quality.slice(0, 5).map(sensor => <li key={sensor.sensor_id}>
<Link to={`/sensors/${sensor.sensor_id}`}>
<span className={`badge ${sensor.status.toLowerCase()}`}>{sensor.status}</span>
<strong>{sensor.name}</strong>
<small>수신 {sensor.received_packets.toLocaleString()} · 누락 {sensor.dropped_packets.toLocaleString()} · 드롭률 {sensor.drop_rate_percent.toFixed(2)}%</small>{sensor.last_error && <small className="error-text">{sensor.last_error}</small>}</Link>
</li>)}</ul> : <div className="state compact-state">등록된 센서가 없습니다.</div>}</article>
</section>
<section className="panel dashboard-recent">
<div className="section-heading">
<div>
<p className="eyebrow">RECENT ACTIVITY</p>
<h2>최근 분석</h2>
</div>
<Link to="/analyses">분석 기록 보기</Link>
</div>{d.recent_analyses.length ? <div className="table-wrap">
<table aria-label="최근 분석">
<thead>
<tr>
<th>분석</th>
<th>상태</th>
<th>후보</th>
<th>Packets / Flows</th>
<th>생성</th>
</tr>
</thead>
<tbody>{d.recent_analyses.map(job => <tr key={job.id}>
<td>
<Link to={`/analyses/${job.id}`}>{job.name}</Link>
</td>
<td>
<span className={`badge ${job.status.toLowerCase()}`}>{job.status}</span>
</td>
<td>{job.candidate_count ?? 0}</td>
<td>{(job.packet_count ?? 0).toLocaleString()} / {(job.flow_count ?? 0).toLocaleString()}</td>
<td>{fmt(job.created_at)}</td>
</tr>)}</tbody>
</table>
</div> : <div className="state compact-state">아직 생성된 분석이 없습니다.</div>}</section>
<section className="metrics dashboard-metrics" aria-label="운영 핵심 지표">
<article className="metric">
<span>온라인 센서</span>
<strong>{d.fleet.online} / {d.fleet.total}</strong>
<small>오프라인 {d.fleet.offline} · 성능 저하 {d.fleet.degraded}</small>
</article>
<article className="metric">
<span>통신 상태</span>
<strong>{d.candidates.communication_status}</strong>
<small>C2 위협 점수와 분리된 운영 관측</small>
</article>
<article className={`metric ${d.candidates.action_required + (d.candidates.action_in_progress ?? 0) ? 'threat' : ''}`}>
<span>조치 필요</span>
<strong>{d.candidates.action_required + (d.candidates.action_in_progress ?? 0)}</strong>
<small>대기 {d.candidates.action_required} · 진행 중 {d.candidates.action_in_progress ?? 0}</small>
</article>
<article className="metric">
<span>분석 필요</span>
<strong>{d.candidates.needs_review}</strong>
<small>최근 24시간 신규 {d.candidates.new_24h}</small>
</article>
<article className="metric">
<span>진행 중 분석</span>
<strong>{d.analyses.active}</strong>
<small>24시간 내 완료 {d.analyses.completed_24h}</small>
</article>
<article className={`metric ${d.analyses.failed_24h ? 'warning' : ''}`}>
<span>24시간 내 실패</span>
<strong>{d.analyses.failed_24h}</strong>
<small>전체 분석 {d.analyses.total}</small>
</article>
<article className={`metric ${d.fleet.dropped_packets ? 'warning' : ''}`}>
<span>센서 누락 패킷</span>
<strong>{d.fleet.dropped_packets.toLocaleString()}</strong>
<small>전체 센서 누적 보고값</small>
</article>
</section>
<section className="dashboard-overview-grid">
<article className="panel">
<div className="section-heading">
<div>
<p className="eyebrow">THREAT TREND</p>
<h2>최근 24시간 후보 추세</h2>
</div>
<Link to="/candidates">전체 후보 보기</Link>
</div>
<MiniChart values={d.candidate_trend.map(bucket => bucket.count)} label="최근 24시간 시간별 신규 후보" />
</article>
<article className="panel">
<div className="section-heading">
<div>
<p className="eyebrow">SEVERITY</p>
<h2>후보 심각도</h2>
</div>
<strong>{d.candidates.total}</strong>
</div>
<div className="severity-bars">{(['critical', 'high', 'medium', 'low'] as const).map(severity => { const value = d.candidates[severity]; const percent = d.candidates.total ? value / d.candidates.total * 100 : 0; return <div key={severity}>
<div>
<span className={`badge ${severity}`}>{severity.toUpperCase()}</span>
<strong>{value}</strong>
</div>
<span className={`severity-track ${severity}`}>
<span style={{ width: `${percent}%` }} />
</span>
</div>; })}</div>
</article>
</section>
</div>}</AsyncState>
</>;
}

function MiniChart({ values, label }: { values: number[]; label: string }) {
  const max = Math.max(...values, 1); const points = values.map((v, i) => `${i * (300 / Math.max(1, values.length - 1))},${100 - v / max * 90}`).join(' ');
  return <svg className="chart" viewBox="0 0 300 110" role="img" aria-label={label}><title>{label}</title><polyline points={points} fill="none" stroke="currentColor" strokeWidth="3"/><line x1="0" y1="100" x2="300" y2="100" /></svg>;
}

function SensorPCAPTable({ segments, showAnalysis = true, label = 'Sensor PCAP archives' }: { segments: SensorPCAP[]; showAnalysis?: boolean; label?: string }) {
  const download = useMutation({ mutationFn: (segment: SensorPCAP) => api.download(`/sensor-pcaps/${segment.id}/download`, segment.filename) });
  return <><div className="table-wrap"><table aria-label={label}><thead><tr>{showAnalysis && <th>Analysis</th>}<th>Sensor</th><th>File</th><th>Size</th><th>Uploaded</th><th>Action</th></tr></thead><tbody>{segments.map(segment => <tr key={segment.id}>{showAnalysis && <td>{segment.analysis_job_id ? <Link to={`/analyses/${segment.analysis_job_id}`}>{segment.analysis_job_id}</Link> : 'Legacy capture'}</td>}<td>{segment.sensor_name ?? segment.sensor_id}{segment.sensor_name && <small>{segment.sensor_id}</small>}</td><td><code>{segment.filename}</code><small>ID {segment.id}</small><small>SHA256 {segment.sha256 ?? 'Not reported'}</small></td><td>{formatBytes(segment.size_bytes)}</td><td>{fmt(segment.uploaded_at)}</td><td><button disabled={download.isPending} onClick={() => download.mutate(segment)}>{download.isPending && download.variables?.id === segment.id ? 'Downloading…' : `Download ${segment.filename}`}</button></td></tr>)}</tbody></table></div>{download.error && <p role="alert" className="error-text">{download.error.message}</p>}</>;
}

function SensorPCAPs() {
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ sensor_id: '', analysis_job_id: '' });
  const query = useQuery<List<SensorPCAP>, Error>({ queryKey: ['sensor-pcaps', page, filters], queryFn: () => api.get(sensorPagePath('/sensor-pcaps', page, filters)) });
  return <><header className="header-actions"><div><p className="eyebrow">CAPTURE ARCHIVE</p><h1>Sensor PCAPs</h1><p className="muted">Download finalized packet captures uploaded by enrolled sensors.</p></div></header>
    <form className="sensor-archive-filters" onSubmit={event => { event.preventDefault(); const form = new FormData(event.currentTarget); setFilters({ sensor_id: String(form.get('sensor_id')), analysis_job_id: String(form.get('analysis_job_id')) }); setPage(1); }}><label>Sensor ID filter<input name="sensor_id"/></label><label>Analysis job ID filter<input name="analysis_job_id"/></label><button>Apply archive filters</button></form>
    <AsyncState query={query}>{data => items(data).length ? <SensorPCAPTable segments={items(data)}/> : <div className="state state-card empty"><span className="state-icon" aria-hidden="true">—</span><span><strong>저장된 Sensor PCAP이 없습니다</strong><small>PCAP 저장을 켠 LIVE 분석이 종료되고 센서 업로드가 완료되면 표시됩니다.</small></span></div>}</AsyncState><SensorPagination data={query.data} onPage={setPage}/>
  </>;
}

function AnalysisPCAPs({ jobId }: { jobId: string }) {
  const [page, setPage] = useState(1);
  const query = useQuery<List<SensorPCAP>, Error>({ queryKey: ['sensor-pcaps', 'analysis', jobId, page], queryFn: () => api.get(sensorPagePath('/sensor-pcaps', page, { analysis_job_id: jobId })) });
  return <section className="panel compact analysis-pcaps" aria-labelledby="analysis-pcaps-heading"><div className="header-actions"><div><h2 id="analysis-pcaps-heading">분석 PCAP</h2><p className="muted">이 분석에서 저장하고 센서 업로드까지 완료한 packet capture입니다.</p></div><Link to="/sensor-pcaps">전체 PCAP 보기</Link></div><AsyncState query={query}>{data => items(data).length ? <SensorPCAPTable segments={items(data)} showAnalysis={false} label="Analysis PCAP archives"/> : <div className="state state-card empty"><span className="state-icon" aria-hidden="true">—</span><span><strong>다운로드 가능한 PCAP이 아직 없습니다</strong><small>PCAP 저장을 요청한 LIVE 분석은 종료·finalize·업로드가 완료된 뒤 파일이 표시됩니다.</small></span></div>}</AsyncState><SensorPagination label="Analysis PCAP pages" data={query.data} onPage={setPage}/></section>;
}

function Sensors() {
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const query = useQuery<List<Sensor>, Error>({ queryKey: ['sensors', page, status], queryFn: () => api.get(sensorPagePath('/sensors', page, { status })) });
  return <><header><p className="eyebrow">FLEET</p><h1>Sensors</h1></header><label>Sensor status<select value={status} onChange={event => { setStatus(event.target.value); setPage(1); }}><option value="">All statuses</option>{['ONLINE', 'OFFLINE', 'DEGRADED', 'CAPTURING', 'ERROR'].map(value => <option key={value}>{value}</option>)}</select></label><AsyncState query={query} empty={d => items(d).length === 0}>{d => <div className="table-wrap"><table aria-label="Sensors"><thead><tr><th>Sensor</th><th>Status</th><th>Heartbeat</th><th>Interface / direction</th><th>Drops</th></tr></thead><tbody>{items(d).map(s => <tr key={s.sensor_id}><td><Link to={`/sensors/${s.sensor_id}`}>{s.name}</Link><small>{s.sensor_id}</small></td><td><span className={`badge ${sensorStatus(s).toLowerCase()}`}>{sensorStatus(s)}</span></td><td>{fmt(s.last_heartbeat ?? s.last_heartbeat_at)}</td><td>{s.interfaces?.slice(0, 1).map((source, index) => <span key={index}>{source.interface ?? source.name} <code>{source.direction}</code></span>)}{s.interfaces?.length ?? 0} observed · <Link to={`/sensors/${s.sensor_id}`}>Interface details</Link></td><td>{s.dropped_packets ?? 0}</td></tr>)}</tbody></table></div>}</AsyncState><SensorPagination data={query.data} onPage={setPage}/></>;
}

function SensorDetail() {
  const { id } = useParams();
  const q = useQuery<Sensor, Error>({ queryKey: ['sensor', id], queryFn: () => api.get(`/sensors/${id}`) });
  return <AsyncState query={q}>{s => { const desired = s.desired_configuration ?? (s.capture_sources && s.internal_networks ? { version: s.config_version, capture_sources: s.capture_sources, internal_networks: s.internal_networks } : undefined); const observed = s.interfaces ? { capture_sources: s.interfaces, internal_networks: [] } : s.observed_configuration; const configured = { ...s, desired_configuration: desired, observed_configuration: observed }; return <><header><p className="eyebrow">SENSOR DETAIL</p><h1>{s.name}</h1><span className={`badge ${sensorStatus(s).toLowerCase()}`}>{sensorStatus(s)}</span></header><section className="grid"><article className="panel"><h2>Resources</h2><dl><dt>CPU</dt><dd>{s.cpu_percent ?? 0}%</dd><dt>Memory</dt><dd>{s.memory_percent ?? 0}%</dd><dt>Disk</dt><dd>{s.disk_percent ?? 0}%</dd><dt>Agent</dt><dd>{s.agent_version ?? s.version ?? 'Not reported'}</dd></dl></article><article className="panel"><h2>Capture</h2><dl><dt>Received</dt><dd>{s.received_packets ?? 0}</dd><dt>Dropped</dt><dd>{s.dropped_packets ?? 0}</dd><dt>PCAP dropped</dt><dd>{s.pcap_dropped_packets ?? 0}</dd><dt>Heartbeat</dt><dd>{fmt(s.last_heartbeat ?? s.last_heartbeat_at)}</dd></dl>{s.last_error && <p role="alert">{s.last_error}</p>}</article></section><ObservedSensorInterfaces key={`observed-${id}`} observed={observed}/>{desired && <ExternalSensorConfiguration key={id} sensor={configured} sensorId={id!} />}</>; }}</AsyncState>;
}

const newSource = (): CaptureSource => ({ interface: '', direction: 'INBOUND', bpf_filter: '', enabled: true, store_pcap: false });
const directions = ['INBOUND', 'OUTBOUND', 'BIDIRECTIONAL', 'UNKNOWN'];

function SourceRows({ sources, setSources, prefix = '' }: { sources: CaptureSource[]; setSources: (value: CaptureSource[]) => void; prefix?: string }) {
  const [position, setPosition] = useState({ page: 1, count: sources.length });
  const last = Math.max(1, Math.ceil(sources.length / 8));
  const page = Math.min(position.page, last);
  if (position.count !== sources.length) setPosition({ page: sources.length > position.count ? last : page, count: sources.length });
  const paging = <SensorPagination label={`${prefix || 'Capture'} interfaces pages`} data={{ items: [], page, page_size: 8, total: sources.length }} onPage={page => setPosition({ page, count: sources.length })}/>;
  const update = (index: number, changes: Partial<CaptureSource>) => setSources(sources.map((source, i) => i === index ? { ...source, ...changes } : source));
  return <div className="source-list">{paging}{sources.slice((page - 1) * 8, page * 8).map((source, offset) => { const index = (page - 1) * 8 + offset; const number = index + 1; const interfaceLabel = prefix ? `${prefix} interface name ${number}` : `Interface name ${number}`; const directionLabel = prefix ? `${prefix} direction ${number}` : `Direction ${number}`; const bpfLabel = prefix ? `${prefix} BPF filter ${number}` : `BPF filter ${number}`; const enabledLabel = prefix ? `${prefix} enabled ${number}` : `Enabled ${number}`; return <fieldset className="source-row" key={index}><legend>{prefix || 'Interface'} {number}</legend><label>{interfaceLabel}<input value={source.interface} onChange={e => update(index, { interface: e.target.value })} required /></label><label>{directionLabel}<select value={source.direction} onChange={e => update(index, { direction: e.target.value })}>{directions.map(direction => <option key={direction}>{direction}</option>)}</select></label><label>{bpfLabel}<input value={source.bpf_filter} onChange={e => update(index, { bpf_filter: e.target.value })} /></label><label className="check"><input type="checkbox" checked={source.enabled} onChange={e => update(index, { enabled: e.target.checked })}/>{enabledLabel}</label>{sources.length > 1 && <button type="button" className="danger" aria-label={`Remove ${prefix ? `${prefix.toLowerCase()} ` : ''}interface ${number}`} onClick={() => setSources(sources.filter((_, i) => i !== index))}>Remove</button>}</fieldset>; })}</div>;
}

function CidrRows({ networks, setNetworks, prefix = '' }: { networks: string[]; setNetworks: (value: string[]) => void; prefix?: string }) {
  const [position, setPosition] = useState({ page: 1, count: networks.length });
  const last = Math.max(1, Math.ceil(networks.length / 32));
  const page = Math.min(position.page, last);
  if (position.count !== networks.length) setPosition({ page: networks.length > position.count ? last : page, count: networks.length });
  const paging = <SensorPagination label={`${prefix || 'Capture'} networks pages`} data={{ items: [], page, page_size: 32, total: networks.length }} onPage={page => setPosition({ page, count: networks.length })}/>;
  return <div className="cidr-list">{paging}{networks.slice((page - 1) * 32, page * 32).map((network, offset) => { const index = (page - 1) * 32 + offset; return <div className="form-inline" key={index}><label>{`${prefix ? `${prefix} ` : ''}Internal CIDR ${index + 1}`}<input value={network} onChange={e => setNetworks(networks.map((value, i) => i === index ? e.target.value : value))} required /></label>{networks.length > 1 && <button type="button" className="danger" aria-label={`Remove internal network ${index + 1}`} onClick={() => setNetworks(networks.filter((_, i) => i !== index))}>Remove</button>}</div>; })}</div>;
}

function ExternalSensors() {
  const [page, setPage] = useState(1);
  const query = useQuery<List<Enrollment>, Error>({ queryKey: ['sensor-enrollments', page], queryFn: () => api.get(sensorPagePath('/sensor-enrollments', page)) });
  return <><header><p className="eyebrow">EXTERNAL FLEET</p><h1>External sensors</h1><RoleControl minimum="ADMIN"><Link className="button-link" to="/external-sensors/enroll">Enroll sensor</Link></RoleControl></header><AsyncState query={query}>{data => items(data).length === 0 ? <div className="state">No external sensor enrollments</div> : <div className="table-wrap"><table aria-label="External sensor enrollments"><thead><tr><th>Name</th><th>Status</th><th>Expires</th><th>Sensor</th></tr></thead><tbody>{items(data).map(enrollment => { const enrollmentId = enrollment.enrollment_id ?? enrollment.id; return <tr key={enrollmentId}><td>{enrollment.name}<small>{enrollmentId}</small></td><td><span className={`badge ${enrollment.status.toLowerCase()}`}>{enrollment.status}</span></td><td>Expires {fmt(enrollment.expires_at)}<small>Created {fmt(enrollment.created_at)}</small><small>Claimed {fmt(enrollment.claimed_at)}</small><small>Revoked {fmt(enrollment.revoked_at)}</small></td><td>{enrollment.sensor_id ? <Link to={`/sensors/${enrollment.sensor_id}`}>{enrollment.sensor_id}</Link> : 'Not claimed'}</td></tr>; })}</tbody></table></div>}</AsyncState><SensorPagination data={query.data} onPage={setPage}/></>;
}

function EnrollSensor() {
  const [sources, setSources] = useState<CaptureSource[]>([newSource()]);
  const [networks, setNetworks] = useState(['10.0.0.0/8']);
  const [requiredError, setRequiredError] = useState<string>();
  const [secret, setSecret] = useState<EnrollmentSecret>();
  const [dismissed, setDismissed] = useState(false);
  const mutation = useMutation({ mutationFn: (body: unknown) => api.post<EnrollmentSecret>('/sensor-enrollments', body), onSuccess: result => { setSecret(result); setDismissed(false); } });
  const submit = (event: FormEvent<HTMLFormElement>) => { event.preventDefault(); if (mutation.isPending) return; const error = sensorRequiredError(sources, networks); setRequiredError(error); if (error) return; const form = new FormData(event.currentTarget); mutation.mutate({ name: form.get('name'), expires_in_seconds: Number(form.get('expires')), capture_sources: sources, internal_networks: networks.map(value => value.trim()) }); };
  const copy = (text: string) => navigator.clipboard?.writeText(text);
  if (secret && !dismissed) return <section className="panel secret" aria-labelledby="enrollment-created"><h1 id="enrollment-created">Enrollment created</h1><p className="warning" role="alert">These credentials are shown only once. Store them securely before leaving this page.</p><label>One-time enrollment token<code className="secret-value">{secret.enrollment_token}</code></label><button type="button" onClick={() => copy(secret.enrollment_token)}>Copy enrollment token</button><label>Install command<code className="secret-value">{secret.install_command}</code></label><button type="button" onClick={() => copy(secret.install_command)}>Copy install command</button><p>Expires {fmt(secret.expires_at)}</p><button type="button" className="secondary" onClick={() => setDismissed(true)}>I have stored these credentials</button></section>;
  if (secret && dismissed) return <section className="panel"><h1>Enrollment secured</h1><p>The token and install command cannot be shown again.</p><Link to="/external-sensors">Return to enrollments</Link></section>;
  return <><header><p className="eyebrow">EXTERNAL FLEET</p><h1>Enroll sensor</h1></header><form className="panel form" onSubmit={submit}><div className="grid"><label>Sensor name<input name="name" required /></label><label>Enrollment lifetime (seconds)<input name="expires" type="number" min="60" defaultValue="3600" required /></label></div><h2>Capture interfaces</h2><SourceRows sources={sources} setSources={setSources}/><button disabled={sources.length >= 128} type="button" className="secondary" onClick={() => setSources([...sources, newSource()])}>Add interface</button><h2>Internal networks</h2><CidrRows networks={networks} setNetworks={setNetworks}/><button disabled={networks.length >= 1024} type="button" className="secondary" onClick={() => setNetworks([...networks, ''])}>Add internal network</button>{requiredError && <p role="alert">{requiredError}</p>}{mutation.error && <p role="alert">{mutation.error.message}</p>}<button disabled={mutation.isPending}>{mutation.isPending ? 'Creating…' : 'Create enrollment'}</button></form></>;
}

function Confirmation({ action, close, confirm, pending }: { action: 'Rotate' | 'Revoke'; close: () => void; confirm: () => void; pending: boolean }) {
  return <div className="dialog-backdrop"><section role="dialog" aria-modal="true" aria-labelledby={`${action}-credential-title`} className="panel dialog"><h2 id={`${action}-credential-title`}>{action} sensor credential</h2><p>{action === 'Rotate' ? 'The current credential will stop working after rotation.' : 'This sensor will no longer be able to authenticate.'}</p><div className="actions"><button className={action === 'Revoke' ? 'danger' : ''} disabled={pending} onClick={confirm}>Confirm {action.toLowerCase()}</button><button className="secondary" onClick={close}>Cancel</button></div></section></div>;
}

function ObservedSensorInterfaces({ observed }: { observed?: SensorConfiguration }) {
  const [observedPage, setObservedPage] = useState(1);
  return <section className="panel"><h2>Observed configuration</h2><p>Reported interface telemetry, not desired configuration.</p>{observed?.capture_sources?.length ? <div className="table-wrap"><table aria-label="Observed interface status"><thead><tr><th>Interface</th><th>Direction / filter</th><th>Status</th><th>Counters</th><th>Error</th></tr></thead><tbody>{observed.capture_sources.slice((observedPage - 1) * 8, observedPage * 8).map((source, index) => <tr key={`${source.interface}-${index}`}><td>{source.interface ?? source.name}</td><td><code>{source.direction}</code> · {source.bpf_filter || 'No filter'}</td><td><span className={`badge ${(source.status ?? 'UNKNOWN').toLowerCase()}`}>{source.status ?? 'UNKNOWN'}</span></td><td>{source.received_packets ?? 0} received / {source.dropped_packets ?? 0} dropped</td><td>{source.last_error ? <span role="alert">{source.last_error}</span> : 'None'}</td></tr>)}</tbody></table></div> : <div className="state">No observed interface configuration</div>}<SensorPagination label="Observed interfaces pages" data={{ items: [], page: observedPage, page_size: 8, total: observed?.capture_sources.length ?? 0 }} onPage={setObservedPage}/></section>;
}

function ExternalSensorConfiguration({ sensor, sensorId }: { sensor: Sensor; sensorId: string }) {
  const [editing, setEditing] = useState(false);
  const desired = sensor.desired_configuration!;
  const draft = useSensorConfigurationDraft(sensorId, { config_version: sensor.config_version ?? sensor.configuration_version ?? desired.version ?? 0, capture_sources: desired.capture_sources, internal_networks: desired.internal_networks });
  const sources = draft.capture_sources, networks = draft.internal_networks;
  const setSources = (capture_sources: CaptureSource[]) => draft.update({ capture_sources });
  const setNetworks = (internal_networks: string[]) => draft.update({ internal_networks });
  const [confirming, setConfirming] = useState<'Rotate' | 'Revoke'>();
  const credential = useMutation({ mutationFn: (action: 'rotate' | 'revoke') => api.post(action === 'rotate' ? `/sensors/${sensorId}/credentials/rotate` : `/sensors/${sensorId}/revoke`), onSuccess: () => setConfirming(undefined) });
  const conflict = draft.error && 'status' in draft.error && draft.error.status === 409;
  return <><section className="panel form"><h2>Desired configuration</h2><p className="muted">Configuration version {draft.config_version || 'unknown'}</p><RoleControl minimum="ADMIN"><button type="button" disabled={!draft.available} onClick={() => setEditing(value => !value)}>{editing ? 'Close desired configuration' : 'Edit desired configuration'}</button></RoleControl>{!draft.available && <div role="alert" className="error-text"><p>{draft.error?.message}</p><Link to="/sensors">Return to sensors to resolve a retained draft</Link></div>}{draft.pending && <p role="status">Saving configuration…</p>}{draft.saved && <p role="status">Configuration saved.</p>}{editing && draft.available && <RoleControl minimum="ADMIN"><form onSubmit={event => { event.preventDefault(); void draft.save(); }}><fieldset disabled={draft.pending}><SourceRows prefix="Desired" sources={sources} setSources={setSources}/><button disabled={sources.length >= 128} type="button" className="secondary" onClick={() => setSources([...sources, newSource()])}>Add desired interface</button><CidrRows prefix="Desired" networks={networks} setNetworks={setNetworks}/><button disabled={networks.length >= 1024} type="button" className="secondary" onClick={() => setNetworks([...networks, ''])}>Add desired internal network</button>{draft.error && <div role="alert" className="error-text"><strong>{conflict ? 'Configuration conflict' : 'Unable to save configuration'}</strong><p>{draft.error.message}</p></div>}<p className="muted">Reload replaces this draft with the latest server configuration and discards unsaved changes only after a successful response.</p><button type="button" onClick={() => void draft.reload()}>Reload latest configuration</button><button disabled={draft.pending}>{draft.pending ? 'Saving…' : 'Save configuration'}</button></fieldset></form></RoleControl>}</section><section className="panel danger-zone"><h2>Sensor credentials</h2><p>Rotating replaces the credential; revoking disconnects the sensor.</p><div className="actions"><RoleControl minimum="ADMIN"><button type="button" className="secondary" onClick={() => setConfirming('Rotate')}>Rotate credential</button></RoleControl><RoleControl minimum="ADMIN"><button type="button" className="danger" onClick={() => setConfirming('Revoke')}>Revoke credential</button></RoleControl></div>{credential.error && <p role="alert">{credential.error.message}</p>}</section>{confirming && <Confirmation action={confirming} pending={credential.isPending} close={() => setConfirming(undefined)} confirm={() => credential.mutate(confirming.toLowerCase() as 'rotate' | 'revoke')}/>}</>;
}

function AnalysisResult({ job }: { job: Job }) {
  const module = job.analysis?.module ?? 'c2';
  const network = module === 'network_anomaly';
  const warnings = [...(job.warnings ?? []), ...(network ? job.network_anomaly?.warnings ?? [] : [])];
  const warning = warnings.length ? <small className="warning">{warnings.join(' · ')}</small> : null;
  if (network || module === 'ddos_attack') {
    const summary = network ? job.network_anomaly?.summary : job.ddos_attack_summary;
    const label = network ? 'Network' : 'DDoS';
    const detailAvailability = !network && <small className="warning">DDoS detail limits unavailable in this list (truncation, lower bounds, report warnings). Open the analysis name for the full report.</small>;
    if (!summary) return <><strong>{label} summary unavailable</strong>{detailAvailability}{warning}</>;
    const count = summary[network ? 'issue_count' : 'finding_count'];
    return <><strong>{typeof count === 'number' ? count : 'Unavailable'}</strong> {label} {network ? 'issues' : 'findings'}
      <small>{typeof summary.verdict === 'string' ? summary.verdict : 'Verdict unavailable'}{!network && <> · {typeof summary.confidence === 'string' ? summary.confidence : 'Unavailable'} confidence</>}</small>
      {summary.coverage_complete !== true && <small className="warning">{summary.coverage_complete === false ? 'Coverage incomplete' : 'Coverage unavailable'}</small>}
      {summary.truncated === true && <small className="warning">Truncated</small>}
      {summary.counts_are_lower_bounds === true && <small className="warning">Counts are lower bounds</small>}
      {detailAvailability}{warning}</>;
  }
  return <><small>C2</small><strong>{job.candidate_count ?? 'Unavailable'}</strong> candidates<small>{job.packet_count ?? 'Unavailable'} packets · {job.flow_count ?? 'Unavailable'} flows</small>{warning}</>;
}

const historyStatuses = ['CREATED', 'WAITING_FOR_SENSOR', 'CAPTURING', 'UPLOADING', 'INGESTING', 'ANALYZING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED'];
const historySorts = ['-created_at', 'created_at', '-updated_at', 'updated_at', 'name', '-name', 'status', '-status', 'source_type', '-source_type'];
type HistoryListState = { page: number; search: string; status: string; source: string; sort: string };
function readHistoryList(params: URLSearchParams): HistoryListState {
  return { page: listPage(params), search: params.get('search') ?? '', status: listEnum(params, 'status', ['', ...historyStatuses]), source: listEnum(params, 'source_type', ['', 'SENSOR_CAPTURE', 'PCAP_UPLOAD']), sort: listEnum(params, 'sort', historySorts, '-created_at') };
}
function writeHistoryList(value: HistoryListState): URLSearchParams {
  const params = new URLSearchParams();
  if (value.page !== 1) params.set('page', String(value.page));
  if (value.search) params.set('search', value.search);
  if (value.status) params.set('status', value.status);
  if (value.source) params.set('source_type', value.source);
  if (value.sort !== '-created_at') params.set('sort', value.sort);
  return params;
}

function AnalysisHistory() {
  const client = useQueryClient();
  const navigation = useResultSelection(readHistoryList, writeHistoryList);
  const applied = navigation.value;
  const valid = navigation.unique && Number.isSafeInteger(applied.page) && applied.page > 0
    && ![applied.status, applied.source, applied.sort].includes('!invalid') && applied.search.length <= 200;
  const [draftState, setDraftState] = useState({ signature: navigation.signature, value: applied });
  if (draftState.signature !== navigation.signature) setDraftState({ signature: navigation.signature, value: applied });
  const draft = draftState.signature === navigation.signature ? draftState.value : applied;
  const setDraft = (value: HistoryListState) => setDraftState({ signature: navigation.signature, value });
  const [editing, setEditing] = useState<{ job: Job; name: string; description: string }>();
  const [deleting, setDeleting] = useState<Job>();
  const parameters = new URLSearchParams({ page: String(applied.page), page_size: '50', sort: applied.sort });
  if (applied.search) parameters.set('search', applied.search);
  if (applied.status) parameters.set('status', applied.status);
  if (applied.source) parameters.set('source_type', applied.source);
  const query = useQuery<Page<Job>, Error>({
    queryKey: ['analysis-history', navigation.signature],
    enabled: valid,
    queryFn: () => api.get(`/analysis-jobs?${parameters.toString()}`),
  });
  const listReturn = useListReturn(valid && !query.isPending, 'history-list-heading', query.data);
  const update = useMutation<Job, Error, { id: string; name: string; description: string }>({
    mutationFn: value => api.patch(`/analysis-jobs/${encodeURIComponent(value.id)}`, { name: value.name, description: value.description }),
    onSuccess: () => { setEditing(undefined); client.invalidateQueries({ queryKey: ['analysis-history'] }); },
  });
  const remove = useMutation<void, Error, string>({
    mutationFn: id => api.delete<void>(`/analysis-jobs/${encodeURIComponent(id)}`),
    onSuccess: () => { setDeleting(undefined); client.invalidateQueries({ queryKey: ['analysis-history'] }); },
  });
  const submitEdit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (editing) update.mutate({ id: editing.job.id, name: editing.name, description: editing.description });
  };
  return <><header className="header-actions"><div><p className="eyebrow">INVESTIGATION ARCHIVE</p><h1 {...listReturn.headingProps}>Analysis history</h1><p className="muted">Review, rename, annotate, or remove completed investigations. Captured evidence and detector settings remain immutable.</p></div><div className="actions">{hasRole('ANALYST') && <Link className="button-link secondary-link" to="/analyses/upload">Upload PCAP</Link>}{hasRole('ANALYST') && <Link className="button-link" to="/analyses/new">New analysis</Link>}</div></header><form className="panel history-filters" onSubmit={event => { event.preventDefault(); navigation.apply({ ...draft, search: draft.search.trim(), page: 1 }); }}><label>Search<input maxLength={200} value={draft.search} onChange={event => setDraft({ ...draft, search: event.target.value })} placeholder="Name or analyst note" /></label><label>Status<select value={draft.status} onChange={event => setDraft({ ...draft, status: event.target.value })}><option value="">All statuses</option>{historyStatuses.map(value => <option key={value}>{value}</option>)}</select></label><label>Source<select value={draft.source} onChange={event => setDraft({ ...draft, source: event.target.value })}><option value="">All sources</option><option value="SENSOR_CAPTURE">Sensor capture</option><option value="PCAP_UPLOAD">PCAP upload</option></select></label><label>Sort analyses<select value={draft.sort} onChange={event => setDraft({ ...draft, sort: event.target.value })}>{historySorts.map(value => <option key={value}>{value}</option>)}</select></label><button>Apply history filters</button></form>{!valid ? <p role="alert">Invalid list filters. Correct the filters and apply again.</p> : <AsyncState query={query} empty={data => items(data).length === 0}>{data => <div className="table-wrap"><table aria-label="Analysis history"><thead><tr><th>Analysis</th><th>Source</th><th>Status</th><th>Observed range</th><th>Created</th><th>Results</th><th>Manage</th></tr></thead><tbody>{items(data).map(job => <tr key={job.id}><td><Link {...listReturn.linkProps(job.id)} to={`/analyses/${encodeURIComponent(job.id)}`}>{job.name}</Link><small>{job.description || job.id}</small></td><td>{job.source_type === 'PCAP_UPLOAD' ? <><strong>PCAP upload</strong><small>{job.source?.filename} · {formatBytes(job.source?.size_bytes)}</small></> : <><strong>{job.mode === 'HISTORICAL' ? 'Historical sensors' : 'Live sensors'}</strong><small>{job.sensor_ids?.length ?? 0} sensor(s)</small></>}</td><td><span className={`badge ${job.status.toLowerCase()}`}>{job.status}</span></td><td>{fmt(job.start_time)}<small>to {fmt(job.end_time)}</small></td><td>{fmt(job.created_at)}</td><td><AnalysisResult job={job}/></td><td><div className="row-actions"><RoleControl minimum="ANALYST"><button type="button" className="secondary" aria-label={`Edit ${job.name}`} onClick={() => setEditing({ job, name: job.name, description: job.description ?? '' })}>Edit</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="danger" aria-label={`Delete ${job.name}`} disabled={!terminalStatuses.has(job.status)} title={terminalStatuses.has(job.status) ? 'Delete analysis' : 'Only terminal analyses can be deleted'} onClick={() => setDeleting(job)}>Delete</button></RoleControl></div></td></tr>)}</tbody></table></div>}</AsyncState>}{valid && query.data && !Array.isArray(query.data) && query.data.total !== undefined && query.data.page !== undefined && query.data.page_size !== undefined && <div className="pagination"><span>Analyses {query.data.items.length ? (query.data.page - 1) * query.data.page_size + 1 : 0}–{query.data.items.length ? Math.min(query.data.page * query.data.page_size, query.data.total) : 0} of {query.data.total}</span><div className="row-actions"><button type="button" className="secondary" disabled={query.data.page <= 1} onClick={() => navigation.apply({ ...applied, page: Math.max(1, query.data!.page! - 1) })}>Previous analyses</button><button type="button" className="secondary" disabled={query.data.page * query.data.page_size >= query.data.total} onClick={() => navigation.apply({ ...applied, page: query.data!.page! + 1 })}>Next analyses</button></div></div>}{editing && <div className="dialog-backdrop"><RoleControl minimum="ANALYST"><form className="panel dialog form" role="dialog" aria-modal="true" aria-labelledby="edit-analysis-title" onSubmit={submitEdit}><h2 id="edit-analysis-title">Edit analysis metadata</h2><p className="muted">Results, source packets, time range, and detector settings cannot be changed. Create a reanalysis to change detection parameters.</p><label>Analysis name<input value={editing.name} maxLength={200} onChange={event => setEditing({ ...editing, name: event.target.value })} required /></label><label>Analyst note<textarea value={editing.description} maxLength={5000} rows={5} onChange={event => setEditing({ ...editing, description: event.target.value })} /></label>{update.error && <p role="alert" className="error-text">{update.error.message}</p>}<div className="actions"><button disabled={update.isPending}>{update.isPending ? 'Saving…' : 'Save changes'}</button><button type="button" className="secondary" onClick={() => setEditing(undefined)}>Cancel</button></div></form></RoleControl></div>}{deleting && <div className="dialog-backdrop"><section className="panel dialog" role="dialog" aria-modal="true" aria-labelledby="delete-analysis-title"><h2 id="delete-analysis-title">Delete analysis</h2><p>Delete <strong>{deleting.name}</strong>, its candidates, and generated PCAP exports? This action cannot be undone.</p>{remove.error && <p role="alert" className="error-text">{remove.error.message}</p>}<div className="actions"><button type="button" className="danger" disabled={remove.isPending} onClick={() => remove.mutate(deleting.id)}>{remove.isPending ? 'Deleting…' : 'Delete permanently'}</button><button type="button" className="secondary" onClick={() => setDeleting(undefined)}>Cancel</button></div></section></div>}</>;
}

function InputInterpretationLimits({ module }: { module: string }) {
  if (module === 'c2') return null;
  return <section className="input-interpretation-limits" aria-label="Interpretation limits"><p>{module === 'ddos_attack'
    ? 'Source addresses are observations, not confirmed attackers. A missing baseline limits findings to possible. This module does not attribute actors, prove service impact, classify application-layer floods, or execute mitigations.'
    : 'A single vantage point cannot prove path loss or its location. Missing evidence is reported, not treated as zero anomalies. Use packet-level PCAP with timestamps and both directions. Aggregated flows cannot supply missing packet-level evidence. ICMP echo RTT is not supplied by the current modern producer. TCP RTT requires eligible sequence/ACK matches and timestamps. Keep capture directions and BPF filters broad enough to include replies.'}</p></section>;
}

function NetworkObservationHelp() {
  return <section className="panel compact"><h2>Network observations and capture evidence</h2><p>Unweighted transport observations, not C2 scores: supported repeated TCP/UDP observations and matched ICMP errors. Packet-based supporting measurements require eligible evidence; ICMP echo RTT is not supplied by the current modern producer.</p><p className="muted">Use packet-level PCAP with timestamps and both directions for richer evidence. Aggregated sensor flows cannot supply missing packet-level evidence. TCP RTT requires eligible sequence/ACK matches and timestamps. Keep capture directions and BPF filters broad enough to include replies. A single vantage point cannot prove path loss or its location. Missing evidence is reported, not treated as zero anomalies. This module has no configurable scoring weights or thresholds.</p></section>;
}

function DDoSAnalysisHelp() {
  return <section className="panel compact"><h2>DDoS attack traffic analysis</h2><p>Classifies bounded TCP, UDP and ICMP flood shapes, the observed victim/participant role, a defensive resource-exhaustion hypothesis, and human-reviewed response options.</p><p className="muted">Source addresses are observations, not confirmed attackers. A missing baseline limits findings to possible. This module does not attribute actors, prove service impact, classify application-layer floods, or execute mitigations.</p></section>;
}

const ddosThresholds = [
  ['ddos_bucket_seconds', 'Packet peak bucket (seconds)', 1, 1, 60, 1],
  ['ddos_min_duration_seconds', 'Minimum observed duration (seconds)', 3, 1, 3600, 1],
  ['ddos_min_source_count', 'Minimum observed sources', 20, 2, 100000, 1],
  ['ddos_min_packet_count', 'Minimum packets', 1000, 1, 9_007_199_254_740_991, 1],
  ['ddos_min_packets_per_second', 'Minimum packets/second', 100, 1, 10000000, 1],
  ['ddos_min_bits_per_second', 'Minimum bits/second', 1000000, 1, 10000000000000, 1],
  ['ddos_baseline_min_buckets', 'Minimum baseline buckets', 20, 5, 3600, 1],
  ['ddos_baseline_ratio', 'Baseline peak ratio', 5, 1, 1000, 0.1],
  ['ddos_mad_z_threshold', 'Robust MAD z threshold', 6, 2, 100, 0.1],
  ['ddos_protocol_share_threshold', 'Protocol shape share', 0.8, 0.5, 1, 0.01],
  ['ddos_tcp_flag_share_threshold', 'TCP flag shape share', 0.8, 0.5, 1, 0.01],
  ['ddos_response_ratio_max', 'Maximum SYN response ratio', 0.2, 0, 1, 0.01],
  ['ddos_reflection_port_share_threshold', 'Reflection source-port share', 0.6, 0.5, 1, 0.01],
  ['ddos_reflection_min_average_packet_bytes', 'Reflection minimum average packet bytes', 256, 1, 65535, 1],
  ['ddos_overlap_window_seconds', 'Multi-vector overlap window (seconds)', 10, 1, 300, 1],
] as const;

function ddosParameters(form: FormData): Record<string, number> {
  return Object.fromEntries(ddosThresholds.map(([name]) => [name, Number(form.get(name))]));
}

function DDoSThresholdFields({ analysis }: { analysis?: Record<string, unknown> }) {
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(ddosThresholds.map(([name, , fallback]) => [name, String(typeof analysis?.[name] === 'number' ? analysis[name] : fallback)])));
  return <fieldset><legend>DDoS traffic thresholds</legend><div className="grid">{ddosThresholds.map(([name, label, , min, max, step]) => <label key={name}>{label}<input name={name} type="number" min={min} max={max} step={step} value={values[name]} onChange={event => setValues(previous => ({ ...previous, [name]: event.target.value }))}/></label>)}</div></fieldset>;
}

// These bounded input disclosures keep their controls mounted and enabled for
// the selected module: FormData, explicit-weight markers and reference owners
// must survive closing/reopening. Disclosure itself never changes request intent.
function PcapUpload() {
  const navigate = useNavigate();
  const [analysisModule, setAnalysisModule] = useState('c2');
  const isC2 = analysisModule === 'c2';
  const isDDoS = analysisModule === 'ddos_attack';
  const submission = usePcapSubmission<Job>();
  const formRef = useRef<HTMLFormElement>(null);
  const [file, setFile] = useState<File>();
  const [validationError, setValidationError] = useState('');
  const [uploadStage, setUploadStage] = useState<'CREATING' | 'UPLOADING' | 'SENT' | 'ACCEPTED'>();
  const [uploadProgress, setUploadProgress] = useState({ loaded: 0, total: 0 });
  const [createdJob, setCreatedJob] = useState<Job>();
  const [detectorWeights, setDetectorWeights] = useState<DetectorWeights>({ ...defaultDetectorWeights });
  const mutation = useMutation<Job | undefined, Error, PcapInvocation<Job>>({
    mutationFn: async invocation => {
      if (!submission.current(invocation)) return;
      const { file: selected, body } = invocation.intent;
      let created = invocation.job;
      if (!created) {
        setUploadStage('CREATING');
        created = await api.post<Job>('/pcap-analysis-jobs/initiate', body);
        if (!submission.admit(invocation, created)) return created;
        setCreatedJob(created);
      }
      if (!submission.current(invocation)) return created;
      const type = selected.name.toLowerCase().endsWith('.pcapng') ? 'application/x-pcapng' : 'application/vnd.tcpdump.pcap';
      setUploadStage('UPLOADING');
      return api.uploadWithProgress<Job>(`/pcap-analysis-jobs/${encodeURIComponent(created.id)}/capture`, selected, type, progress => {
        if (!submission.current(invocation)) return;
        setUploadProgress(progress);
        setUploadStage(progress.total > 0 && progress.loaded >= progress.total ? 'SENT' : 'UPLOADING');
      });
    },
    onSuccess: (job, invocation) => { if (job && submission.current(invocation)) { setUploadStage('ACCEPTED'); navigate(`/analyses/${job.id}`); } },
    onSettled: (_job, _error, invocation) => submission.settled(invocation),
  });
  const { retire } = submission;
  const { reset } = mutation;
  const retireUpload = useCallback(() => {
    retire();
    reset();
    setCreatedJob(undefined);
    setUploadStage(undefined);
    setUploadProgress({ loaded: 0, total: 0 });
  }, [retire, reset]);
  const updateDetectorWeights = useCallback((value: DetectorWeights) => {
    retireUpload();
    setDetectorWeights(value);
  }, [retireUpload]);
  const start = (element: HTMLFormElement, retry?: PcapInvocation<Job>) => {
    setValidationError('');
    if (isC2 && !(element.elements.namedItem('max_candidates') as HTMLInputElement).reportValidity()) return;
    if (!file) { setValidationError('Select a PCAP or PCAPNG file.'); return; }
    if (file.size > PCAP_UPLOAD_MAX_BYTES) { setValidationError('PCAP files must be 500 MiB or smaller.'); return; }
    const form = new FormData(element);
    const analysis: Record<string, unknown> = {
      module: analysisModule,
      ...(isC2 ? {
        profile: 'ddos_botnet',
        max_candidates: Number(form.get('max_candidates')), minimum_candidate_score: Number(form.get('score')),
        minimum_distinct_clients: Number(form.get('hosts')),
        single_host_detection_enabled: form.get('single_host_detection_enabled') === 'on',
        periodicity_min_samples: Number(form.get('samples')),
        ml_anomaly_enabled: form.get('ml_anomaly_enabled') === 'on',
        ml_anomaly_allow_standalone: form.get('ml_anomaly_allow_standalone') === 'on',
        ...(form.has('detector_weights_explicit') ? { detector_weights: detectorWeights } : {}),
      } : {}),
      ...(isDDoS ? ddosParameters(form) : {}),
    };
    const body = {
      name: String(form.get('name')),
      description: String(form.get('description') ?? ''),
      ...(isDDoS ? ddosReferenceParameters(form) : {}),
      filename: file.name,
      analysis_module: analysisModule,
      internal_networks: String(form.get('internal_networks')).split(',').map(value => value.trim()).filter(Boolean),
      analysis,
      idempotency_key: idempotencyKey(),
    };
    const invocation = submission.begin(body, file, retry);
    if (invocation) mutation.mutate(invocation);
  };
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    start(event.currentTarget);
  };
  const stageLabel = uploadStage === 'CREATING'
    ? '분석 작업을 생성하는 중…'
    : uploadStage === 'UPLOADING'
      ? `파일 전송 중 · ${formatBytes(uploadProgress.loaded)} / ${formatBytes(uploadProgress.total)}`
      : uploadStage === 'SENT'
        ? '전송 완료 · 서버 저장 확인 중'
        : uploadStage === 'ACCEPTED'
          ? '업로드 완료 · 분석 준비로 이동합니다'
          : '';
  return <>
    <header className="header-actions"><div><p className="eyebrow">OFFLINE INVESTIGATION</p><h1>Upload PCAP</h1></div><div className="actions"><button type="button" onClick={() => { retireUpload(); setAnalysisModule('ddos_attack'); }}>Offline attack triage</button><Link to="/analyses">View analysis history</Link></div></header>
    <form ref={formRef} className="panel form analysis-input-form" onSubmit={submit} onChange={event => {
      const target = event.target as HTMLInputElement;
      // The unnamed preset selector also changes explicit/default wire policy.
      if (target.name || target.matches('.detector-weights select')) retireUpload();
    }}>
    <div className="required-inputs">
      <label>Analysis name<input name="name" required maxLength={200} /></label>
      <label>Analysis module<select name="analysis_module" value={analysisModule} onChange={event => setAnalysisModule(event.target.value)}><option value="c2">C2 detection</option><option value="ddos_attack">DDoS attack analysis</option><option value="network_anomaly">Network anomaly</option></select></label>
      <label>Capture file<input name="pcap" type="file" accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap,application/octet-stream" onChange={event => { const selected = event.currentTarget.files?.[0]; retireUpload(); setValidationError(''); if (selected && selected.size > PCAP_UPLOAD_MAX_BYTES) { event.currentTarget.value = ''; setFile(undefined); setValidationError('PCAP files must be 500 MiB or smaller.'); return; } setFile(selected); }} required /></label>
      <div className="grid"><label>{isDDoS ? 'Protected-side networks' : 'Internal networks'}<input name="internal_networks" aria-describedby={isDDoS ? 'protected-networks-help' : undefined} defaultValue="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16" required /></label></div>
    </div>
      {file && <div className="file-summary" role={uploadStage ? undefined : 'status'}><strong>{file.name}</strong><span>{formatBytes(file.size)}</span></div>}
    <InputInterpretationLimits module={analysisModule}/>
    <section className="submission-next" aria-label="Submission phase" role="status" aria-live="polite"><strong>{mutation.error ? '요청 실패 · 수락 여부 확인 필요' : stageLabel || '입력 준비'}</strong><p>{mutation.isPending ? 'Next: 서버 수락 응답을 기다리세요. 전송 완료는 저장 확인이 아닙니다.' : mutation.error ? 'Next: 오류와 기존 작업 상태를 확인한 뒤 재시도하세요.' : 'Next: 필수 입력을 확인한 뒤 분석을 시작하세요.'}</p></section>
    {uploadStage === 'UPLOADING' && uploadProgress.total > 0 && <progress aria-label="PCAP upload progress" max={uploadProgress.total} value={uploadProgress.loaded}/>}
      {(validationError || mutation.error) && <div role="alert" className="error-text"><p>{validationError || mutation.error?.message}</p>{createdJob && mutation.variables && <div className="actions"><Link to={`/analyses/${createdJob.id}`}>생성된 작업 보기</Link><button type="button" className="secondary" disabled={mutation.isPending} onClick={() => { if (formRef.current) start(formRef.current, mutation.variables); }}>기존 작업으로 업로드 재시도</button></div>}</div>}
      <button disabled={mutation.isPending}>{mutation.isPending ? 'Uploading and analyzing…' : 'Upload and analyze'}</button>
      {isDDoS && <p id="protected-networks-help" className="muted">Enter the protected/capture-side networks you know, including public IPv4 hosts (/32) or IPv6 CIDRs (for example 2001:db8::/64). These networks determine traffic direction and eligible target roles; the private defaults do not cover a public target. Do not broaden them unless they match your capture context.</p>}
    {analysisModule === 'network_anomaly' && <NetworkSourceCapability selection="PCAP_UPLOAD"/>}
    {isDDoS && <p>This offline triage is not a general intrusion detector. It assesses TCP, UDP and ICMP flood shapes, not application-layer attacks or all malicious packets.</p>}
    <details className="input-advanced"><summary>Advanced options / 고급 설정</summary><div className="advanced-fields">
      <label>Analyst note<textarea name="description" rows={3} maxLength={5000} placeholder="Case, ticket, or collection context" /></label>
    {analysisModule === 'network_anomaly' && <NetworkObservationHelp/>}
      {isDDoS && <><DDoSAnalysisHelp/><DDoSThresholdFields/><DDoSNormalReference disabled={mutation.isPending}/></>}
      <fieldset hidden={!isC2} disabled={!isC2} style={!isC2 ? { display: 'none' } : undefined}><legend>C2 candidate thresholds</legend><div className="grid"><label>Max candidates (최대 후보 수)<input name="max_candidates" type="number" min="1" max="10000" step="1" defaultValue="100" required /></label><label>Minimum score<input name="score" type="number" min="0" max="100" defaultValue="0" required /></label><label>Minimum internal hosts<input name="hosts" type="number" min="2" defaultValue="3" required /></label><label>Beacon minimum samples<input name="samples" type="number" min="3" defaultValue="5" required /></label></div></fieldset>
      <fieldset hidden={!isC2} disabled={!isC2} style={!isC2 ? { display: 'none' } : undefined}><SingleHostDetectionFields/><DetectorWeightFields weights={detectorWeights} setWeights={updateDetectorWeights} enabled={isC2}/><fieldset><legend>모집단 이상 탐지</legend><label className="check"><input type="checkbox" name="ml_anomaly_enabled"/>후보군 대비 이상 통신 탐지 사용</label><label className="check"><input type="checkbox" name="ml_anomaly_allow_standalone"/>이상 탐지만으로 후보 생성 허용</label><p className="muted">기본값은 사용 안 함입니다. 단독 후보 생성은 실험 기능이며, 허용하지 않으면 다른 탐지 근거가 있는 후보의 점수만 보강합니다.</p></fieldset></fieldset>
      <p className="muted">Supported containers: classic PCAP and PCAPNG. Supported packet links include Ethernet, raw IP, Linux cooked capture v1/v2, and loopback. The upload limit is 500 MiB and 2,000,000 packets.</p>
    </div></details>
    </form>
  </>;
}

function NewAnalysis() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<'LIVE' | 'HISTORICAL'>('LIVE');
  const [analysisModule, setAnalysisModule] = useState('c2');
  const isC2 = analysisModule === 'c2';
  const isDDoS = analysisModule === 'ddos_attack';
  const submission = useDDoSSubmission(analysisModule);
  const [detectorWeights, setDetectorWeights] = useState<DetectorWeights>({ ...defaultDetectorWeights });
  const mutation = useMutation({ mutationFn: (body: unknown) => api.post<Job>('/analysis-jobs', body), onSuccess: (job, body) => { const module = (body as { analysis: { module: string } }).analysis.module; if (submission.owns(module) && (module !== 'ddos_attack' || submission.current(body))) navigate(`/analyses/${job.id}`); }, onSettled: () => submission.settled() });
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (mutation.isPending) return;
    if (isC2 && !(event.currentTarget.elements.namedItem('max_candidates') as HTMLInputElement).reportValidity()) return;
    const form = new FormData(event.currentTarget);
    const start = new Date();
    const end = new Date(start.getTime() + Number(form.get('duration')) * 1000);
    const body = {
      name: form.get('name'),
      ...(isDDoS ? ddosReferenceParameters(form) : {}),
      idempotency_key: idempotencyKey(),
      sensor_ids: form.getAll('sensor_ids'),
      mode: form.get('mode'),
      start_time: start.toISOString(),
      end_time: end.toISOString(),
      internal_networks: String(form.get('internal_networks')).split(',').map(value => value.trim()).filter(Boolean),
      capture: { duration_seconds: Number(form.get('duration')), max_packets: Number(form.get('max_packets')), directions: form.getAll('directions'), bpf_filter: form.get('bpf'), store_pcap: form.get('store_pcap') === 'on' },
      analysis: form.get('analysis_module') === 'network_anomaly' ? { module: 'network_anomaly' } : isDDoS ? { module: 'ddos_attack', ...ddosParameters(form) } : { module: 'c2', profile: 'ddos_botnet', max_candidates: Number(form.get('max_candidates')), minimum_candidate_score: Number(form.get('score')), minimum_distinct_clients: Number(form.get('hosts')), single_host_detection_enabled: form.get('single_host_detection_enabled') === 'on', ...(form.has('detector_weights_explicit') ? { detector_weights: detectorWeights } : {}), ml_anomaly_enabled: form.get('ml_anomaly_enabled') === 'on', ml_anomaly_allow_standalone: form.get('ml_anomaly_allow_standalone') === 'on' },
    };
    const intent = isDDoS ? submission.prepare(form, () => body) : body;
    if (intent) mutation.mutate(intent);
  };
  return <><header><p className="eyebrow">INVESTIGATION</p><h1>New analysis</h1></header><form className="panel form analysis-input-form" onSubmit={submit} onChange={event => { if (mutation.isPending && (event.target as HTMLInputElement).name) submission.invalidate(); }}>
    <div className="required-inputs">
    <label>Analysis name<input name="name" required /></label><label>Analysis module<select name="analysis_module" value={analysisModule} onChange={event => setAnalysisModule(event.target.value)}><option value="c2">C2 detection</option><option value="ddos_attack">DDoS attack analysis</option><option value="network_anomaly">Network anomaly</option></select></label>
    <SensorSelection onSelectionChange={() => { if (mutation.isPending) submission.invalidate(); }}/>
    <div className="grid"><label>Data source<select name="mode" value={mode} onChange={event => setMode(event.target.value as 'LIVE' | 'HISTORICAL')}><option value="LIVE">Live capture</option><option value="HISTORICAL">Historical</option></select></label><label>Duration (seconds)<input name="duration" type="number" min="1" defaultValue="300" /></label><label>Internal networks<input name="internal_networks" defaultValue="10.0.0.0/8" required /></label></div>
    </div>
    <InputInterpretationLimits module={analysisModule}/>
    <section className="submission-next" aria-label="Submission phase" role="status" aria-live="polite"><strong>{mutation.isPending ? '요청 중 · 서버 수락 확인 대기' : mutation.error ? '요청 실패 · 수락 여부 확인 필요' : '입력 준비'}</strong><p>{mutation.isPending ? 'Next: 서버 응답을 기다리세요.' : mutation.error ? 'Next: 오류와 기존 작업 상태를 확인한 뒤 재시도하세요.' : 'Next: 필수 입력을 확인한 뒤 분석을 시작하세요.'}</p></section>
    {mutation.error && <p role="alert">{mutation.error.message}</p>}<button disabled={mutation.isPending}>{mutation.isPending ? 'Starting…' : 'Start analysis'}</button>
    {analysisModule === 'network_anomaly' && <NetworkSourceCapability selection={mode}/>}
    <details className="input-advanced"><summary>Advanced options / 고급 설정</summary><div className="advanced-fields">
    {analysisModule === 'network_anomaly' && <><NetworkObservationHelp/></>}{isDDoS && <><DDoSAnalysisHelp/><DDoSThresholdFields/><DDoSNormalReference disabled={mutation.isPending}/></>}
    <div className="grid"><label>Maximum packets<input name="max_packets" type="number" min="1" defaultValue="2000000" /></label><label>BPF filter<input name="bpf" defaultValue="ip" /></label></div>
    <fieldset hidden={!isC2} disabled={!isC2} style={!isC2 ? { display: 'none' } : undefined}><legend>C2 candidate thresholds</legend><div className="grid"><label>Max candidates (최대 후보 수)<input name="max_candidates" type="number" min="1" max="10000" step="1" defaultValue="100" required /></label><label>Minimum score<input name="score" type="number" min="0" max="100" defaultValue="50" /></label><label>Minimum internal hosts<input name="hosts" type="number" min="2" defaultValue="3" /></label></div></fieldset><fieldset><legend>Directions</legend>{['INBOUND','OUTBOUND'].map(value => <label className="check" key={value}><input type="checkbox" name="directions" value={value} defaultChecked/>{value}</label>)}</fieldset><fieldset hidden={!isC2} disabled={!isC2} style={!isC2 ? { display: 'none' } : undefined}><SingleHostDetectionFields/><DetectorWeightFields weights={detectorWeights} setWeights={setDetectorWeights} enabled={isC2}/><fieldset><legend>모집단 이상 탐지</legend><label className="check"><input type="checkbox" name="ml_anomaly_enabled"/>후보군 대비 이상 통신 탐지 사용</label><label className="check"><input type="checkbox" name="ml_anomaly_allow_standalone"/>이상 탐지만으로 후보 생성 허용</label><p className="muted">기본값은 사용 안 함입니다. 단독 후보 생성은 실험 기능이며, 허용하지 않으면 다른 탐지 근거가 있는 후보의 점수만 보강합니다.</p></fieldset></fieldset><label className="check"><input type="checkbox" name="store_pcap" defaultChecked/>Store PCAP</label>
    </div></details></form></>;
}

function JobReanalysis({ job, visible = true }: { job: Job; visible?: boolean }) {
  const navigate = useNavigate();
  const [singleHostDetectionEnabled, setSingleHostDetectionEnabled] = useState(job.analysis?.single_host_detection_enabled === true);
  const recordedLimit = job.analysis?.max_candidates;
  const maxCandidatesInput = useRef<HTMLInputElement>(null);
  const [maxCandidates, setMaxCandidates] = useState(String(typeof recordedLimit === 'number' && Number.isInteger(recordedLimit) && recordedLimit >= 1 && recordedLimit <= 10000 ? recordedLimit : 100));
  const recorded = job.analysis?.detector_weights;
  const initialWeights = detectorDefinitions.reduce<DetectorWeights>((result, [name]) => {
    const value = recorded && typeof recorded === 'object' ? (recorded as Record<string, unknown>)[name] : undefined;
    result[name] = typeof value === 'number' && value >= 0 && value <= 2 ? value : 1;
    return result;
  }, {});
  const [weights, setWeights] = useState<DetectorWeights>(initialWeights);
  const reanalyze = useMutation({
    mutationFn: () => api.post<Job>(`/analysis-jobs/${encodeURIComponent(job.id)}/reanalyze`, { idempotency_key: idempotencyKey(), detector_weights: weights, max_candidates: Number(maxCandidates), single_host_detection_enabled: singleHostDetectionEnabled }),
    onSuccess: created => navigate(`/analyses/${encodeURIComponent(created.id)}`),
  });
  if (!visible) return <section aria-label="Reanalysis status">{reanalyze.isPending && <p role="status">재분석 생성 중…</p>}{reanalyze.error && <p role="alert">{reanalyze.error.message}</p>}</section>;
  return <section className="panel compact"><h2>가중치 조정 후 재분석</h2><p className="muted">데이터셋 {job.dataset_id}을 다시 업로드하거나 파싱하지 않고 탐지 가중치별 후보 점수를 비교합니다.</p><label>Max candidates (최대 후보 수)<input name="max_candidates" type="number" min="1" max="10000" step="1" required ref={maxCandidatesInput} value={maxCandidates} onChange={event => setMaxCandidates(event.target.value)} /></label><SingleHostDetectionFields checked={singleHostDetectionEnabled} onChange={setSingleHostDetectionEnabled}/><DetectorWeightFields weights={weights} setWeights={setWeights} applyDefault={false}/>{reanalyze.error && <p role="alert" className="error-text">{reanalyze.error.message}</p>}<button disabled={reanalyze.isPending} onClick={() => { if (!reanalyze.isPending && maxCandidatesInput.current?.reportValidity()) reanalyze.mutate(); }}>{reanalyze.isPending ? '재분석 생성 중…' : '탐지 가중치로 재분석'}</button></section>;
}

function DDoSJobReanalysis({ job }: { job: Job }) {
  const navigate = useNavigate();
  const submission = useDDoSSubmission(job.id);
  const reanalyze = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post<Job>(`/analysis-jobs/${encodeURIComponent(job.id)}/reanalyze`, body),
    onSuccess: (created, body) => { if (submission.current(body)) navigate(`/analyses/${encodeURIComponent(created.id)}`); },
    onSettled: () => submission.settled(),
  });
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const body = submission.prepare(form, () => ({
      idempotency_key: idempotencyKey(),
      ...ddosParameters(form),
      ...ddosReferenceParameters(form),
    }));
    if (body) reanalyze.mutate(body);
  };
  return <form className="panel compact form" onSubmit={submit} onChange={event => { if (reanalyze.isPending && (event.target as HTMLInputElement).name) submission.invalidate(); }}><h2>DDoS threshold 재분석</h2><p className="muted">원본 dataset {job.dataset_id}을 다시 수집하거나 파싱하지 않고 DDoS threshold snapshot만 변경합니다.</p><DDoSThresholdFields analysis={job.analysis}/><DDoSNormalReference inherit datasetId={job.dataset_id} disabled={reanalyze.isPending}/>{reanalyze.error && <p role="alert" className="error-text">{reanalyze.error.message}</p>}<button disabled={reanalyze.isPending}>{reanalyze.isPending ? '재분석 생성 중…' : 'DDoS threshold로 재분석'}</button></form>;
}

function AIArtifactPanel({ assessmentId, visible = true }: { assessmentId: string; visible?: boolean }) {
  const queryClient = useQueryClient();
  const language = useReportLanguage();
  const artifacts = useQuery<List<AIArtifact>, Error>({
    queryKey: ['ai-artifacts', assessmentId],
    queryFn: () => api.get(`/ai-assessments/${assessmentId}/artifacts`),
    retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  const review = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'approve' | 'reject' }) => api.post(`/ai-artifacts/${id}/${action}`, { note: 'Reviewed from C2Hunter web console' }),
    onSuccess: async () => queryClient.invalidateQueries({ queryKey: ['ai-artifacts', assessmentId] }),
  });
  if (!visible) return <section aria-label={`Artifact review status ${assessmentId}`}>
    {review.isPending && <p role="status">{review.variables.id} · {review.variables.action} · 검토 저장 중…</p>}
    {review.error && <p role="alert" className="error-text">{review.variables?.id} · 초안 검토 실패: {review.error.message}</p>}
  </section>;
  if (artifacts.isLoading) return <p role="status">AI 생성 초안을 불러오는 중…</p>;
  if (artifacts.isError) return <p role="alert" className="error-text">AI 생성 초안을 불러오지 못했습니다: {historicalAccessDenied(artifacts.error) ? historicalErrorText(artifacts.error, language) : artifacts.error.message}</p>;
  if (!items(artifacts.data).length) return <p className="muted">생성된 Splunk/MISP 초안이 없습니다.</p>;
  return <section aria-label="AI-generated artifacts" className="artifact-grid">
    {items(artifacts.data).map(artifact => {
      const content = artifact.content ?? {};
      const event = content.Event && typeof content.Event === 'object' ? content.Event as Record<string, unknown> : {};
      const attributes = Array.isArray(event.Attribute) ? event.Attribute.filter(value => value && typeof value === 'object') as Record<string, unknown>[] : [];
      const isMisp = artifact.artifact_type === 'MISP_DRAFT';
      return <article className="artifact-card" key={artifact.id}>
        <div className="header-actions"><h4>{isMisp ? 'MISP draft' : artifact.artifact_type === 'SPLUNK_HUNT' ? 'Splunk hunting SPL' : 'Splunk scheduled detection'}</h4><span className={`badge ${artifact.approved_status.toLowerCase()}`}>{artifact.approved_status}</span></div>
        {isMisp ? <><p><strong>Not published</strong> · {String(event.info ?? 'C2Hunter candidate draft')}</p><dl><dt>IOC</dt><dd>{attributes.map(item => String(item.value ?? '')).filter(Boolean).join(', ') || '없음'}</dd><dt>Attributes</dt><dd>{attributes.length}</dd></dl></> : <><p>{String(content.purpose ?? '')}</p><pre className="artifact-code"><code>{String(content.spl ?? '')}</code></pre></>}
        <p className="muted">AI-generated, analyst review required · {artifact.validation_status}</p>
        {artifact.approved_status === 'PENDING' && <div className="row-actions"><RoleControl minimum="ANALYST"><button type="button" disabled={review.isPending} onClick={() => review.mutate({ id: artifact.id, action: 'approve' })}>Approve draft</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="secondary" disabled={review.isPending} onClick={() => review.mutate({ id: artifact.id, action: 'reject' })}>Reject draft</button></RoleControl></div>}
      </article>;
    })}
    {review.error && <p role="alert" className="error-text">초안 검토 실패: {review.error.message}</p>}
  </section>;
}

function AIFeedbackPanel({ assessmentId, visible = true }: { assessmentId: string; visible?: boolean }) {
  const queryClient = useQueryClient();
  const language = useReportLanguage();
  const [verdict, setVerdict] = useState<AIFeedback['verdict']>('NEED_MORE_DATA');
  const [note, setNote] = useState('');
  const feedback = useQuery<List<AIFeedback>, Error>({
    queryKey: ['ai-feedback', assessmentId],
    queryFn: () => api.get(`/ai-assessments/${assessmentId}/feedback`),
    retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  const submit = useMutation({
    mutationFn: () => api.post(`/ai-assessments/${assessmentId}/feedback`, { verdict, note }),
    onSuccess: async () => {
      setNote('');
      await queryClient.invalidateQueries({ queryKey: ['ai-feedback', assessmentId] });
    },
  });
  if (!visible) return <section aria-label={`Feedback status ${assessmentId}`}>
    {submit.isPending && <p role="status">{assessmentId} · Saving feedback…</p>}
    {submit.error && <p role="alert" className="error-text">{assessmentId} · 피드백 저장 실패: {historicalAccessDenied(submit.error) ? historicalErrorText(submit.error, language) : submit.error.message}</p>}
  </section>;
  return <section className="feedback-panel" aria-label="Analyst confirmed feedback">
    <h4>Analyst feedback</h4>
    <p className="muted">Confirmed analyst feedback is append-only and does not replace the AI verdict above.</p>
    {feedback.isLoading && <p role="status">분석가 피드백을 불러오는 중…</p>}
    {feedback.isError && <p role="alert" className="error-text">피드백 조회 실패: {historicalAccessDenied(feedback.error) ? historicalErrorText(feedback.error, language) : feedback.error.message}</p>}
    {!feedback.isError && items(feedback.data).map(item => <article className="feedback-entry" key={item.id}><span className={`badge feedback-${item.verdict.toLowerCase()}`}>{item.verdict}</span><p>{item.note}</p><small>{item.created_by} · {fmt(item.created_at)}</small></article>)}
    <RoleControl minimum="ANALYST"><form onSubmit={event => { event.preventDefault(); if (!submit.isPending && note.trim() && !historicalAccessDenied(feedback.error) && !historicalAccessDenied(submit.error)) submit.mutate(); }}>
      <label>Confirmed assessment<select value={verdict} onChange={event => setVerdict(event.target.value as AIFeedback['verdict'])}><option value="CONFIRM_C2">Confirm C2</option><option value="CONFIRM_BENIGN">Confirm benign</option><option value="NEED_MORE_DATA">Need more data</option><option value="REJECT_EXPLANATION">Reject AI explanation</option></select></label>
      <label>Analyst note<textarea required minLength={1} maxLength={5000} value={note} onChange={event => setNote(event.target.value)} /></label>
      <RoleControl minimum="ANALYST"><button disabled={submit.isPending || !note.trim() || historicalAccessDenied(feedback.error) || historicalAccessDenied(submit.error)}>{submit.isPending ? 'Saving feedback…' : 'Save confirmed feedback'}</button></RoleControl>
    </form></RoleControl>
    {submit.error && <p role="alert" className="error-text">피드백 저장 실패: {historicalAccessDenied(submit.error) ? historicalErrorText(submit.error, language) : submit.error.message}</p>}
  </section>;
}

function AIAnalysisPanel({ job, knownCandidateIds, visible = true }: { job: Job; knownCandidateIds: string[]; visible?: boolean }) {
  const queryClient = useQueryClient();
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const [shadow, setShadow] = useState(false);
  const [historical, setHistorical] = useState(false);
  const [pinnedBaseline, setPinnedBaseline] = useState<{ runId?: string; reference: BaselineReference } | null>(null);
  const [savedRunId, setSavedRunId] = useState<string>();
  const capabilities = useQuery<{ available: boolean; remote: boolean; destination?: string | null; provider?: string; model_name?: string; reason?: string | null }, Error>({
    queryKey: ['ai-capabilities'], queryFn: () => api.get('/ai-capabilities'), enabled: hasRole('ANALYST'), retry: false,
  });
  const config = capabilities.data;
  const [consentedDestination, setConsentedDestination] = useState<string | null>(null);
  const allowRemote = Boolean(config?.remote && config.destination && consentedDestination === config.destination);
  const [candidateLimit, setCandidateLimit] = useState(5);
  const runs = useQuery<List<AIRun>, Error>({
    queryKey: ['ai-runs', job.id],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(job.id)}/ai-runs`),
    refetchInterval: query => items(query.state.data).some(run => !terminalStatuses.has(run.status)) ? 2000 : false,
  });
  const saved = items(runs.data).find(item => item.id === savedRunId) ?? items(runs.data)[0];
  const baselineReference = pinnedBaseline?.runId === saved?.id ? pinnedBaseline?.reference ?? null : null;
  const run = useQuery<AIRun, Error>({
    queryKey: ['ai-run', saved?.id], queryFn: () => api.get(`/ai-runs/${saved?.id}`),
    enabled: Boolean(saved?.id), retry: false,
    refetchInterval: query => query.state.error || !terminalStatuses.has(query.state.data?.status ?? saved?.status ?? '') ? 2000 : false,
  });
  // A terminal observation must win over an older running response from either endpoint.
  const detail = run.data?.id === saved?.id ? run.data : undefined;
  const latest = saved && terminalStatuses.has(saved.status) && !terminalStatuses.has(detail?.status ?? '') ? saved : detail ?? saved;
  const terminalRun = Boolean(latest && terminalStatuses.has(latest.status));
  const assessments = useQuery<List<AIAssessment>, Error>({
    // The terminal snapshot needs its own fetch, fenced from any in-flight partial response.
    queryKey: ['ai-assessments', latest?.id, terminalRun ? 'terminal' : 'active'],
    queryFn: () => api.get(`/ai-runs/${latest?.id}/assessments`),
    enabled: Boolean(latest?.id),
    retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
    refetchInterval: query => !historicalAccessDenied(query.state.error) && latest && !terminalRun ? 2000 : false,
  });
  const start = useMutation({
    mutationFn: () => api.post<AIRun>(`/analysis-jobs/${encodeURIComponent(job.id)}/ai-runs`, {
      idempotency_key: `web-${job.id}-${Date.now()}`,
      candidate_limit: candidateLimit,
      ...(shadow ? { discovery_mode: 'shadow' } : {}),
      ...(shadow && historical ? { analysis_kind: 'C2', baseline_mode: 'historical', baseline_reference: baselineReference } : {}),
      language,
      allow_remote: allowRemote,
    }),
    retry: false,
    onError: () => { if (historical) setPinnedBaseline(null); },
    onSuccess: async () => {
      setPinnedBaseline(null);
      setSavedRunId(undefined);
      await queryClient.invalidateQueries({ queryKey: ['ai-runs', job.id] });
    },
  });
  const completed = job.status === 'COMPLETED' || job.status === 'PARTIALLY_COMPLETED';
  const canStart = completed && config?.available === true && !capabilities.isError && (!config.remote || allowRemote) && (!historical || !shadow || baselineReference !== null);
  return <section className={visible ? 'panel' : undefined} aria-labelledby={visible ? 'ai-c2-analysis-heading' : undefined} aria-label={visible ? undefined : 'AI C2 실행 상태'}>
    {!visible && <>
    {start.isPending && <p role="status">AI 분석 수락 확인 중</p>}
    {start.error && <p role="alert">AI Run 생성 실패: {start.error.message}</p>}
    {latest && <p role="status">AI C2 {latest.status} · AI 조사에서 범위와 실행 상세를 확인하세요.</p>}
    {run.isError && <p role="alert">실행 상세를 읽지 못했습니다. 범위를 확인할 수 없습니다.</p>}
    </>}
    {visible && <>
    <div className="header-actions">
      <div><p className="eyebrow">BOUNDED EVIDENCE</p><h2 id="ai-c2-analysis-heading">AI C2 분석</h2></div>
      <div className="ai-run-controls"><label>Candidate limit<select value={candidateLimit} onChange={event => setCandidateLimit(Number(event.target.value))}>{[1, 2, 3, 4, 5].map(value => <option key={value} value={value}>{value}</option>)}</select></label><RoleControl minimum="ANALYST"><button type="button" disabled={!canStart || start.isPending} onClick={() => start.mutate()}>{start.isPending ? 'AI 분석 실행 중…' : 'Run AI analysis'}</button></RoleControl></div>
    </div>
    <RoleControl><label className="check"><input type="checkbox" checked={shadow} disabled={start.isPending} onChange={event => { setShadow(event.target.checked); setHistorical(false); setPinnedBaseline(null); }}/>{t('Opt in to behavioral discovery (shadow)', '행동 기반 탐색 사용 (shadow, 선택 사항)')}</label></RoleControl>
    <p className="muted">{t('Shadow review only: does not change source scores or automatically block traffic. The 1–5 candidate budget still applies.', 'Shadow 검토 전용: 원본 점수를 변경하지 않으며 자동 차단하지 않습니다. 후보 1–5개 제한은 유지됩니다.')}</p>
    {shadow && <RoleControl><label className="check"><input type="checkbox" checked={historical} disabled={start.isPending} onChange={event => { setHistorical(event.target.checked); setPinnedBaseline(null); }}/>{t('Use historical reference (optional)', '과거 참조 사용 (선택 사항)')}</label></RoleControl>}
    </>}
    {shadow && historical && <RoleControl><HistoricalReferenceInput key={`${job.id}:${saved?.id ?? 'none'}`} jobId={job.id} value={baselineReference} onChange={value => { setPinnedBaseline(value ? { runId: saved?.id, reference: value } : null); start.reset(); }} disabled={start.isPending} requestError={start.error} visible={visible}/></RoleControl>}
    {visible && <>
    {config && <p>{t('Provider / model / destination', '제공자 / 모델 / 전송 대상')}: {config.provider ?? '—'} · {config.model_name ?? '—'} · {config.destination ?? '—'}</p>}
    {config?.remote && <label className="check"><input type="checkbox" checked={allowRemote} disabled={!config.destination || start.isPending} onChange={event => setConsentedDestination(event.target.checked ? config.destination ?? null : null)}/>{t('I consent to sending bounded evidence to this remote model destination.', '이 원격 모델 대상에 제한된 증거를 전송하는 데 동의합니다.')}</label>}
    {capabilities.isLoading && <p role="status">{t('Checking AI availability…', 'AI 사용 가능 여부 확인 중…')}</p>}
    {(capabilities.isError || config?.available === false) && <p role="alert">{t('AI is unavailable', 'AI를 사용할 수 없습니다')}: {capabilities.error?.message ?? config?.reason}</p>}
    {!completed && <p className="muted">완료되거나 부분 완료된 분석에서만 새 AI Run을 시작할 수 있습니다.</p>}
    {runs.isError && <p role="alert" className="error-text">AI 분석 기능을 사용할 수 없습니다: {runs.error.message}</p>}
    {start.error && <p role="alert" className="error-text">AI Run 생성 실패: {historical ? historicalErrorText(start.error, language) : start.error.message}</p>}
    {!runs.isLoading && !latest && !runs.isError && <p className="muted">아직 실행된 AI Run이 없습니다.</p>}
    {items(runs.data).length > 0 && <label>{t('Saved AI run', '저장된 AI 실행')}<select value={saved?.id ?? ''} disabled={start.isPending} onChange={event => { setSavedRunId(event.target.value); setPinnedBaseline(null); start.reset(); }}>{items(runs.data).map(item => <option key={item.id} value={item.id}>{item.created_at} · {item.status} · {item.id}</option>)}</select></label>}
    {latest && <><div className="ai-run-summary"><span className={`badge ${latest.status.toLowerCase()}`}>{latest.status}</span><span>{latest.candidate_count}개 후보</span><span>{fmt(latest.created_at)}</span>{latest.error_code && <span className="error-text">{latest.error_code}: {latest.error_message}</span>}</div><progress aria-label="AI analysis progress" max="100" value={latest.progress_percent ?? (latest.status === 'COMPLETED' ? 100 : 0)} /></>}
    {latest?.baseline_summary?.schema_version === 'historical-baseline-v1' && <HistoricalReferenceDetails key={`${job.id}:${latest.id}:${latest.baseline_summary.scope_id}`} runId={latest.id} summary={latest.baseline_summary}/>}
    {latest?.selection_summary?.version === 'behavior-selection-v1' && <C2DiscoverySelection key={latest.id} runId={latest.id} summary={latest.selection_summary}/>}
    {run.isError && <p role="alert" className="error-text">{t('Run details could not be read; coverage is unconfirmed', '실행 상세를 읽지 못했습니다. 범위를 확인할 수 없습니다')}: {run.error.message}</p>}
    {assessments.isError && <p role="alert" className="error-text">{t('AI assessments could not be read', 'AI 판정을 읽지 못했습니다')}: {historicalAccessDenied(assessments.error) ? historicalErrorText(assessments.error, language) : assessments.error.message}</p>}
    {assessments.isLoading && latest && <p role="status">AI 후보 판정을 불러오는 중…</p>}
    </>}
    {/* Keep mutation owners at stable positions; only their presentation unmounts. */}
    {!assessments.isError && items(assessments.data).map(item => {
      const result = item.assessment;
      return <article className={visible ? 'ai-assessment' : undefined} key={item.id}>
        {visible && <>
        <div className="header-actions"><h3>{(!item.discovery_origin && latest?.discovery_mode !== 'shadow') || knownCandidateIds.includes(item.candidate_id) ? <Link to={`/candidates/${item.candidate_id}`}>{item.external_ip}</Link> : item.external_ip}</h3><div><span className={`badge verdict-${result.candidate.verdict.toLowerCase()}`}>AI {result.candidate.verdict}</span> <strong>{t('Model confidence', '신뢰도')} {Math.round(result.candidate.confidence * 100)}%</strong> <span>Review priority {item.review_priority ?? 0}</span></div></div>
        <C2AssessmentDetails key={`${latest?.id}:${item.id}`} item={item}/>
        </>}
        <AIArtifactPanel assessmentId={item.id} visible={visible}/>
        <AIFeedbackPanel assessmentId={item.id} visible={visible}/>
      </article>;
    })}
  </section>;
}

function PcapAnalysisLifecycle({ job }: { job: Job }) {
  const phase = job.processing?.phase ?? job.status;
  const preparation = new Set(['UPLOAD_STORED', 'PARSING', 'INDEXING']);
  const analysis = new Set(['ANALYSIS_QUEUED', 'ANALYSIS_RUNNING', 'FINALIZING', 'ANALYZING']);
  const terminal = new Set(['COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED']);
  const current = terminal.has(phase) ? 3 : analysis.has(phase) ? 2 : preparation.has(phase) ? 1 : 0;
  const details: Record<number, string> = {
    0: phase === 'UPLOAD_PENDING' ? '업로드를 시작할 준비가 되었습니다.' : 'PCAP 파일을 서버로 전송하고 저장을 확인하고 있습니다.',
    1: 'PCAP을 읽고 분석 데이터를 준비하고 있습니다.',
    2: phase === 'ANALYSIS_QUEUED' ? '분석 작업이 실행 대기 중입니다.' : phase === 'FINALIZING' ? '분석 결과를 안전하게 저장하고 있습니다.' : '탐지 분석을 실행하고 있습니다.',
    3: phase === 'FAILED' ? '분석이 실패했습니다. 오류 정보를 확인하세요.' : phase === 'CANCELLED' ? '분석이 취소되었습니다.' : '분석 결과가 저장되었습니다.',
  };
  return <section className="panel analysis-lifecycle" aria-label="PCAP 분석 처리 단계">
    <ol>{['업로드', '분석 준비', '분석 중', '완료'].map((label, index) => <li key={label} data-state={index < current ? 'complete' : index === current ? 'current' : 'pending'}><span aria-hidden="true">{index + 1}</span><strong>{label}</strong></li>)}</ol>
    <p role="status">{details[current]}</p>
    {job.processing?.phase_started_at && <small>현재 단계 시작 {fmt(job.processing.phase_started_at)}</small>}
  </section>;
}

function DDoSReportPending({ job }: { job: Job }) {
  const failed = job.status === 'FAILED';
  const cancelled = job.status === 'CANCELLED';
  const terminal = terminalStatuses.has(job.status);
  const heading = failed ? 'DDoS analysis failed' : cancelled ? 'DDoS analysis cancelled' : terminal ? 'DDoS report unavailable' : job.status === 'UPLOAD_PENDING' ? 'Awaiting capture upload' : job.status === 'ANALYZING' ? 'DDoS analysis in progress' : 'Preparing DDoS analysis';
  const reason = (job.transitions ?? []).filter(transition => transition.to_status === job.status).at(-1)?.reason;
  return <section className="panel" aria-label="DDoS report status"><h2>{heading}</h2>
    <p role={terminal ? 'alert' : 'status'}>{terminal ? 'No DDoS report is available for this job. This is not a clean result.' : 'The DDoS report is not ready yet. No attack conclusion is available while processing continues.'}</p>
    <p lang="ko">{terminal ? '이 작업의 DDoS 보고서가 없습니다. 정상 결과를 의미하지 않습니다.' : 'DDoS 분석 준비 또는 처리 중입니다. 아직 공격 여부를 판단할 수 없습니다.'}</p>
    {(failed || cancelled) && <p>{reason || 'No terminal reason was recorded.'}</p>}
  </section>;
}

function JobDetail() {
  const { id } = useParams();
  return <ReportLanguageScope key={id} showControl={false}><JobDetailOwner id={id!}/></ReportLanguageScope>;
}

function JobDetailOwner({ id }: { id: string }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const focusCandidates = useRef(false);
  const [aiOpened, setAiOpened] = useState(false);
  const [workOpened, setWorkOpened] = useState(false);
  const preview = useCandidateQueueSelection('job-candidate-heading');
  const candidatePage = preview.page ?? 1;
  const setCandidatePage = preview.setPage;
  const [view, setView] = useState<'results' | 'ai' | 'work'>('results');
  const [investigation, setInvestigation] = useState<(InvestigationSelection & { jobId: string })>();
  const investigate = (ip: string, side: InvestigationSelection['side'] = 'either') => {
    setAiOpened(true);
    setView('ai');
    setInvestigation(previous => ({ jobId: id!, ip, side, sequence: (previous?.sequence ?? 0) + 1 }));
    document.getElementById('ip-investigation-entry')?.scrollIntoView?.({ block: 'start' });
  };
  const [detailsOwner, setDetailsOwner] = useState<string>();
  const [notice, setNotice] = useState('');
  const q = useQuery<Job, Error>({
    queryKey: ['job', id],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(id)}`),
    refetchInterval: query => terminalStatuses.has(query.state.data?.status ?? '') ? false : 3000,
  });
  const candidates = useQuery<Page<Candidate>, Error>({
    queryKey: ['job-candidates', id, candidatePage],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(id)}/candidates?page=${candidatePage}&page_size=25&minimum_score=0&sort=-score`),
    enabled: preview.page !== undefined && q.data !== undefined && (q.data.analysis?.module ?? 'c2') === 'c2',
    refetchInterval: () => terminalStatuses.has(q.data?.status ?? '') ? false : 3000,
  });
  useCandidateQueueReturn(preview, !q.isPending && !candidates.isPending, candidates.data);
  const knownCandidates = useQuery<List<Candidate>, Error>({
    queryKey: ['job-ai-known-candidates', id],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(id)}/candidates?page_size=200`),
    enabled: aiOpened && q.data !== undefined && (q.data.analysis?.module ?? 'c2') === 'c2',
  });
  const cancel = useMutation({ mutationFn: () => api.post(`/analysis-jobs/${encodeURIComponent(id)}/cancel`, { reason: 'operator requested from web console' }), onSuccess: () => { setNotice('Cancellation requested'); q.refetch(); } });
  return <AppJobDetailOwner jobId={id} sourceError={q.isError && hasRole('ANALYST')}>
    <AsyncState query={q}>{j => {
    const terminal = terminalStatuses.has(j.status);
    const source = j.source;
    const module = j.analysis?.module ?? 'c2';
    const showGuidance = (module === 'ddos_attack' && j.source_type === 'PCAP_UPLOAD') || Object.hasOwn(j, 'pcap_attack_guidance');
    // Exact apply_job_packet_limit producer contract, including saved reports
    // that predate coverage propagation. Never classify unknown prose as benign.
    const networkCaptureWarnings = module === 'network_anomaly' ? strings(j.warnings).flatMap(warning => {
      const match = /^capture\.max_packets 제한으로 분석 데이터셋을 (0|[1-9][0-9]*) packets로 절단했습니다 \(([1-9][0-9]*) packets 제외\)$/.exec(warning);
      return match?.[0] === warning ? [{ warning, retained: match[1], excluded: match[2] }] : [];
    }) : [];
    return <>
      <header className={`header-actions ${module === 'c2' ? 'c2-result-header' : module === 'network_anomaly' ? 'network-job-header' : module === 'ddos_attack' ? 'ddos-result-header' : ''}`}><div><p className="eyebrow">{module === 'c2' ? t('C2 ANALYSIS', 'C2 분석') : 'ANALYSIS DETAIL'}</p><h1>{module === 'ddos_attack' && j.name?.length > 80 ? t('DDoS analysis', 'DDoS 분석') : j.name}</h1><span className={`badge ${(j.status ?? 'unavailable').toLowerCase()}`}>{j.status ?? t('Status unavailable', '상태 확인 불가')}</span>{module !== 'c2' && module !== 'network_anomaly' && module !== 'ddos_attack' && <p className="record-id">Job {j.id}{j.dataset_id ? ` · Dataset ${j.dataset_id}` : ''}</p>}</div><div className="c2-header-actions"><Link to="/analyses">{module === 'c2' ? t('Back to analysis history', '분석 이력으로') : 'Back to analysis history'}</Link>{module === 'c2' && <ReportLanguageSelector/>}</div></header>
      {module !== 'c2' && module !== 'network_anomaly' && module !== 'ddos_attack' && (j.source_type === 'PCAP_UPLOAD' || j.processing) && <PcapAnalysisLifecycle job={j}/>}
      {j.description && module !== 'c2' && module !== 'network_anomaly' && module !== 'ddos_attack' && <section className="panel"><h2>Analyst note</h2><p>{j.description}</p></section>}
      {(module !== 'c2' && (!terminal || ('error_code' in j && j.error_code === 'LIVE_CAPTURE_RESTART_INCOMPLETE') || (module !== 'network_anomaly' && strings(j.warnings).length > 0) || cancel.error || notice)) && <section className={module === 'ddos_attack' ? 'panel ddos-job-warnings' : 'panel'}>
        {(!terminal && typeof j.progress_percent === 'number') && <label>Progress <progress value={terminal ? 100 : j.progress_percent ?? 0} max="100">{terminal ? 100 : j.progress_percent}%</progress></label>}
        {'error_code' in j && j.error_code === 'LIVE_CAPTURE_RESTART_INCOMPLETE' && <div role="alert" aria-label="Incomplete LIVE capture" className="warning"><p lang="ko">컨트롤러 재시작으로 데이터셋 저장 전에 LIVE 캡처가 중단되었습니다. 수락된 메모리 내 flow batch가 유실되었을 수 있습니다. 새 캡처를 시작하세요. 표시된 0건은 트래픽이 없었다는 뜻이 아닙니다.</p><p lang="en">Controller restart interrupted LIVE capture before its dataset was saved; accepted in-memory flow batches may have been lost. Start a new capture. Displayed zero counts do not mean no traffic was observed.</p></div>}
        {(module !== 'network_anomaly' || !terminal) && strings(j.warnings).map(warning => <p className="warning" key={warning}>{warning}</p>)}
        {module === 'network_anomaly' && !terminal && <p role="status">{t('Current phase', '현재 단계')}: {j.processing?.phase ?? j.status}</p>}
        {!terminal && <RoleControl minimum="ANALYST"><button className="danger" disabled={cancel.isPending} onClick={() => cancel.mutate()}>{cancel.isPending ? 'Cancelling…' : 'Cancel analysis'}</button></RoleControl>}
        {cancel.error && <p role="alert" className="error-text">{cancel.error.message}</p>}{notice && <p role="status">{notice}</p>}
      </section>}
      {networkCaptureWarnings.map(({ warning, retained, excluded }) => <p className="warning" key={warning}>{t(`Capture limit: ${retained} packets retained · ${excluded} excluded. Excluded traffic was not analyzed.`, `캡처 제한: 패킷 ${retained}개 보존 · ${excluded}개 제외. 제외된 트래픽은 분석되지 않았습니다.`)}</p>)}
      {module === 'network_anomaly' ? <NetworkAnomalyPanel inheritLanguage key={j.id} report={j.network_anomaly} job={j}><NetworkAIInterpretation key={j.id} jobId={j.id} completed={j.status === 'COMPLETED' && Boolean(j.network_anomaly)}/></NetworkAnomalyPanel> : module === 'ddos_attack' && j.ddos_attack ? <DDoSAttackPanel inheritLanguage savedResult={<DDoSAIInterpretation key={j.id} jobId={j.id} completed={false}/>} key={`${j.id}:${j.ddos_attack.primary_finding_id ?? 'none'}:${String(j.ddos_attack.summary?.finding_count ?? 'unknown')}`} report={j.ddos_attack} job={{ id: j.id, dataset_id: j.dataset_id, source_type: j.source_type, source: j.source, internal_networks: j.internal_networks }} detailOwner={detailsOwner} setDetailOwner={setDetailsOwner}>{showGuidance && <PcapAttackGuidance job={j} detailOwner={detailsOwner} setDetailOwner={setDetailsOwner}/>}<PcapGuidanceAIScope/><DDoSAIInterpretation jobId={j.id} completed={j.status === 'COMPLETED'}/></DDoSAttackPanel> : module === 'ddos_attack' ? <><ReportLanguageSelector/><DDoSReportPending job={j}/><DDoSAIInterpretation key={j.id} jobId={j.id} completed={false}/></> : module === 'c2' ? null : <p role="alert">Unsupported analysis module.</p>}
      {module === 'network_anomaly' && terminal && strings(j.warnings).length > 0 && <section className="panel" aria-label={t('Original job warnings', '원본 작업 경고')}><h2>{t('Original job warnings', '원본 작업 경고')}</h2>{strings(j.warnings).map(warning => <p className="warning" key={warning}>{warning}</p>)}</section>}
      {module === 'c2' && <section aria-label={t('C2 result summary', 'C2 결과 요약')} className="panel c2-result-summary" lang={language}>
        <h2>{j.status === 'FAILED' ? t('Analysis failed · No final conclusion', '분석 실패 · 최종 결론 없음') : j.status === 'CANCELLED' ? t('Analysis cancelled · No final conclusion', '분석 취소 · 최종 결론 없음') : j.status === 'PARTIALLY_COMPLETED' ? t('Partially completed · Limited coverage', '부분 완료 · 관측 범위 제한') : !terminal ? t('Analysis in progress · Awaiting a final conclusion', '분석 진행 중 · 최종 결론 대기') : candidates.isError ? t('Candidate read failed · Coverage unconfirmed', '후보 조회 실패 · 범위 확인 불가') : candidates.data?.total === 0 ? t('0 retained candidates · Not a safety verdict', '보존된 탐지 후보 0건 · 안전 판정 아님') : candidates.data?.total !== undefined ? t(`${candidates.data.total} detected candidates · Review required`, `탐지 후보 ${candidates.data.total}건 · 검토 필요`) : t('Candidate count unconfirmed', '탐지 후보 수 확인 중')}</h2>
        <p>{t('Retained candidates only, not a safety verdict for all traffic. AI execution and analyst workflow are separate.', '보존된 후보 범위이며 전체 트래픽의 안전 판정이 아닙니다. AI 실행 여부와 분석가 처리 상태는 별개입니다.')}</p>
        {j.candidate_selection && <div role={j.candidate_selection.truncated ? 'alert' : 'status'} aria-label={t('Candidate selection at analysis time', '분석 시점 후보 선택')} className={j.candidate_selection.truncated ? 'warning' : 'muted'}>
          <strong>{t('Candidate selection at analysis time', '분석 시점 후보 선택')}</strong>
          <p>{t(`${j.candidate_selection.selected_count} of ${j.candidate_selection.eligible_count} eligible selected · ${j.candidate_selection.omitted_count} omitted · Limit ${j.candidate_selection.limit}`, `선택 ${j.candidate_selection.selected_count} / 대상 ${j.candidate_selection.eligible_count} · 제외 ${j.candidate_selection.omitted_count} · 제한 ${j.candidate_selection.limit}`)}</p>
          <p>{t('Highest scores retained first, including communication status candidates; ties keep the existing IP order. Raw traffic facts are unchanged.', '통신 상태 후보를 포함하여 점수가 높은 후보부터 보존하며, 동점이면 기존 IP 순서를 유지합니다. 원본 트래픽 사실은 변경되지 않습니다.')}</p>
        </div>}
        {(j.status === 'FAILED' || j.status === 'CANCELLED') && <p role="alert">{j.transitions?.filter(item => item.to_status === j.status).at(-1)?.reason ?? t('No terminal reason recorded', '종료 사유 기록 없음')}</p>}
        {'error_code' in j && j.error_code === 'LIVE_CAPTURE_RESTART_INCOMPLETE' && <div role="alert" aria-label="Incomplete LIVE capture" className="warning"><p lang="ko">컨트롤러 재시작으로 데이터셋 저장 전에 LIVE 캡처가 중단되었습니다. 수락된 메모리 내 flow batch가 유실되었을 수 있습니다. 새 캡처를 시작하세요. 표시된 0건은 트래픽이 없었다는 뜻이 아닙니다.</p><p lang="en">Controller restart interrupted LIVE capture before its dataset was saved; accepted in-memory flow batches may have been lost. Start a new capture. Displayed zero counts do not mean no traffic was observed.</p></div>}
        {strings(j.warnings).map(warning => <p className="warning" key={warning}>{warning}</p>)}
        <div className="c2-next-check"><p>{t('Next check: inspect candidate evidence and analyst workflow.', '다음 확인: 후보의 탐지 근거와 처리 상태를 확인하세요.')}</p><button type="button" className="secondary" onClick={() => { focusCandidates.current = true; setView('results'); document.getElementById('job-candidate-heading')?.focus(); }}>{t('Review candidates', '후보 검토로 이동')}</button></div>
        <ul className="c2-key-facts" aria-label={t('Key facts', '핵심 사실')}>
          {[[t('Packets', '패킷'), j.packet_count], [t('Flows', 'Flow'), j.flow_count], [t('Retained candidates', '보존 후보'), candidates.isError ? undefined : candidates.data?.total], [t('Sensors', '센서'), Array.isArray(j.sensor_ids) ? j.sensor_ids.length : undefined]].map(([label, value]) => <li key={String(label)}><span>{label}</span><strong>{typeof value === 'number' ? value.toLocaleString() : t('Unknown', '확인 불가')}</strong></li>)}
        </ul>
        {(j.start_time || j.end_time || j.updated_at) && <p className="muted">{t('Observed', '관측')}: {fmt(j.start_time)} – {fmt(j.end_time)} · {t('Updated', '갱신')}: {fmt(j.updated_at)}</p>}
        {!terminal && <div className="c2-active-status"><p role="status">{t('Current phase', '현재 단계')}: {j.processing?.phase ?? j.status}</p>{typeof j.progress_percent === 'number' && <label>{t('Progress', '진행률')} <progress value={j.progress_percent} max="100">{j.progress_percent}%</progress></label>}<RoleControl minimum="ANALYST"><button className="danger" disabled={cancel.isPending} onClick={() => cancel.mutate()}>{cancel.isPending ? t('Cancelling…', '취소 중…') : t('Cancel analysis', '분석 취소')}</button></RoleControl></div>}
        {cancel.error && <p role="alert" className="error-text">{cancel.error.message}</p>}{notice && <p role="status">{notice}</p>}
        {candidates.data?.workflow_counts && <section aria-label={t('Candidate workflow', 'Candidate 처리 현황')} className="c2-workflow-summary"><p>{t('Workflow scope: minimum score 0 · Excluded candidates omitted · Before severity/verdict/workflow/TI filters (not this page).', '처리 현황 범위: 최소 점수 0 · 제외 후보 미포함 · 심각도/판정/처리 상태/TI 필터 적용 전 집계 (현재 페이지 아님).')}</p><ul>{([
          [t('Needs review', '미분석'), candidates.data.workflow_counts.needs_review], [t('In review', '분석 중'), candidates.data.workflow_counts.in_review], [t('Action required', '조치 필요'), candidates.data.workflow_counts.action_required], [t('Action in progress', '조치 중'), candidates.data.workflow_counts.action_in_progress], [t('Action completed', '조치 완료'), candidates.data.workflow_counts.action_completed], [t('False positive', '오탐 처리 완료'), candidates.data.workflow_counts.false_positive],
        ] as const).map(([label, value]) => <li key={label}>{label} <strong>{value ?? t('Unknown', '확인 불가')}</strong></li>)}</ul></section>}
      </section>}
      {module === 'c2' && <nav aria-label={t('Analysis purpose', '분석 목적')} className="row-actions c2-purpose-nav">
        <button type="button" aria-pressed={view === 'results'} onClick={() => setView('results')}>{t('Results & evidence', '결과·근거')}</button>
        <button type="button" aria-pressed={view === 'ai'} onClick={() => { setAiOpened(true); setView('ai'); }}>{t('AI investigation', 'AI 조사')}</button>
        <button type="button" aria-pressed={view === 'work'} onClick={() => { setWorkOpened(true); setView('work'); }}>{t('Work information', '작업 정보')}</button>
      </nav>}
      {module === 'c2' && <ReanalysisTrafficScope job={j}/> }
      {module === 'c2' && view === 'results' && <section className="panel compact c2-candidate-list" lang={language}>
        <h2 id="job-candidate-heading" tabIndex={-1} ref={node => { if (node && focusCandidates.current) { node.focus(); focusCandidates.current = false; } }}>{t('Detected candidates', '탐지 후보')}</h2>
        <p className="muted">{t('Open a candidate for all retained evidence, hosts, sensors, network details and observation times.', '후보를 열면 보존된 전체 근거, 호스트·센서, 네트워크 정보와 관측 시각을 확인할 수 있습니다.')}</p>
        <div className={`candidate-queue${preview.selected ? ' is-selected' : ''}`}><div>{preview.page === undefined ? <p role="alert">{t('Invalid candidate page', '잘못된 후보 페이지')}</p> : <AsyncState query={candidates} empty={data => items(data).length === 0}>{data => <div className="table-wrap"><table aria-label="Analysis candidates"><thead><tr><th>{t('Candidate', '후보')}</th><th>{t('Score / severity', '점수 / 심각도')}</th><th>{t('Analyst workflow', '처리 상태')}</th><th>{t('External TI', '외부 TI')}</th></tr></thead><tbody>{items(data).map(candidate => <tr key={candidate.id}>
          <td><Link to={`/candidates/${encodeURIComponent(candidate.id)}`}>{candidate.candidate_ip}</Link><button type="button" className="secondary" aria-label={t(`Preview candidate ${candidate.candidate_ip}`, `후보 미리보기 ${candidate.candidate_ip}`)} {...preview.buttonProps(candidate.id)}>{t('Preview', '미리보기')}</button><RoleControl minimum="ANALYST"><button type="button" className="secondary investigate-ip-button" aria-label={`Investigate candidate ${candidate.candidate_ip}`} onClick={() => investigate(candidate.candidate_ip)}>{t('Investigate IP', 'IP 조사')}</button></RoleControl>{candidate.candidate_kind === 'COMMUNICATION_STATUS' && <small>{t('Communication status candidate', '통신 상태 후보')}</small>}</td>
          <td><strong>{candidate.score}</strong><small className={candidate.severity.toLowerCase()}>{candidate.severity}</small></td><td><CandidateWorkflowBadge candidate={candidate}/></td><td><CandidateThreatIntel assessment={candidate.ti_assessment}/></td>
        </tr>)}</tbody></table></div>}</AsyncState>}{candidates.data?.total !== undefined && <CandidatePagination data={candidates.data} page={candidatePage} onPage={setCandidatePage} language={language}/>}</div>{preview.opened && <ResultDetailPanel headingLabel={t('Selected candidate detail', '선택한 후보 상세')} closeLabel={t('Close candidate detail', '후보 상세 닫기')} focusOnSelection={!preview.restoring} selection={preview.selected} onClose={preview.close} returnFocus={preview.returnFocus}>{preview.selected && <CandidateQueuePreview key={preview.selected} id={preview.selected} jobId={id} language={language} onOpenFull={preview.depart}/>}</ResultDetailPanel>}</div></section>}
      {module === 'c2' && aiOpened && <section aria-label="AI 조사">
        <AIAnalysisPanel visible={view === 'ai'} job={j} knownCandidateIds={knownCandidates.isError ? [] : items(knownCandidates.data).map(candidate => candidate.id)}/>
      </section>}
      {showGuidance && !(module === 'ddos_attack' && j.ddos_attack) && <ReportLanguageScope key={`pcap-guide-${j.id}`}><PcapAttackGuidance job={j} detailOwner={detailsOwner} setDetailOwner={setDetailsOwner}/></ReportLanguageScope>}
      {module !== 'c2' && <button type="button" className="secondary" aria-expanded={detailsOwner === j.id} onClick={() => setDetailsOwner(detailsOwner === j.id ? undefined : j.id)}>{module === 'network_anomaly' ? t('Work information', '작업 정보') : '작업 상세 / Job details'}</button>}
      {((module === 'c2' && view === 'work') || detailsOwner === j.id) && <>
      {module === 'network_anomaly' && <section className="panel network-work-information" aria-label={t('Work information', '작업 정보')}><h2>{t('Work information', '작업 정보')}</h2><p>{j.name}</p><dl><dt>Job</dt><dd>{j.id}</dd><dt>Dataset</dt><dd>{j.dataset_id ?? 'Not reported'}</dd></dl>{(j.source_type === 'PCAP_UPLOAD' || j.processing) && <PcapAnalysisLifecycle job={j}/>} {j.description && <><h3>Analyst note</h3><p>{j.description}</p></>}{strings(j.warnings).map(warning => <p className="warning" key={warning}>{warning}</p>)}</section>}
      {module === 'ddos_attack' && <>{j.name?.length > 80 && <h2 className="ddos-full-name">{j.name}</h2>}<p className="record-id">Job {j.id}{j.dataset_id ? ` · Dataset ${j.dataset_id}` : ''}</p>{(j.source_type === 'PCAP_UPLOAD' || j.processing) && <PcapAnalysisLifecycle job={j}/>} {j.description && <section className="panel"><h2>Analyst note</h2><p>{j.description}</p></section>}</>}
      {module === 'c2' && <><ReanalysisTrafficScope job={j} work/><p className="record-id">Job {j.id}{j.dataset_id ? ` · Dataset ${j.dataset_id}` : ''}</p>{(j.source_type === 'PCAP_UPLOAD' || j.processing) && <PcapAnalysisLifecycle job={j}/>} {j.description && <section className="panel"><h2>Analyst note</h2><p>{j.description}</p></section>}</>}
      {module !== 'c2' && <><section className="metrics compact"><article><strong>{(j.packet_count ?? 0).toLocaleString()}</strong><span>Packets</span></article><article><strong>{(j.flow_count ?? 0).toLocaleString()}</strong><span>Flows</span></article>{j.analysis?.module === 'network_anomaly' ? <article><strong>{j.network_anomaly?.version === 'network-pattern-report-v1' ? (typeof j.network_anomaly.summary?.flow_count === 'number' ? j.network_anomaly.summary.flow_count.toLocaleString() : '—') : j.network_anomaly?.flows?.length.toLocaleString() ?? '—'}</strong><span>Observed bidirectional flows</span></article> : String(module) === 'ddos_attack' ? <article><strong>{Number(j.ddos_attack?.summary.finding_count ?? 0).toLocaleString()}</strong><span>DDoS findings</span></article> : <article><strong>{(j.candidate_count ?? 0).toLocaleString()}</strong><span>Candidates</span></article>}<article><strong>{strings(j.sensor_ids).length}</strong><span>Sensors</span></article></section></>}
      <section className="grid compact">
        <article className="panel"><h2>Source and parsing</h2><dl><dt>Type</dt><dd>{j.source_type === 'PCAP_UPLOAD' ? 'PCAP upload' : j.mode ?? 'Sensor capture'}</dd><dt>File</dt><dd>{source?.filename ?? 'Sensor dataset'}</dd><dt>Format</dt><dd>{source?.capture_format ?? 'Not reported'}</dd><dt>Size</dt><dd>{formatBytes(source?.size_bytes)}</dd><dt>Captured packets</dt><dd>{formatValue(source?.captured_packet_count)}</dd><dt>Parsed packets</dt><dd>{formatValue(source?.parsed_packet_count)}</dd><dt>Skipped packets</dt><dd>{formatValue(source?.skipped_packet_count)}</dd><dt>Link types</dt><dd>{formatValue(source?.link_types)}</dd><dt>SHA-256</dt><dd className="hash-value">{source?.sha256 ?? 'Not applicable'}</dd></dl></article>
        <article className="panel"><h2>Observation timeline</h2><dl><dt>Observed from</dt><dd>{fmt(j.start_time)}</dd><dt>Observed to</dt><dd>{fmt(j.end_time)}</dd><dt>Created</dt><dd>{fmt(j.created_at)}</dd><dt>Updated</dt><dd>{fmt(j.updated_at)}</dd><dt>Completed</dt><dd>{fmt(j.completed_at)}</dd><dt>Parent analysis</dt><dd>{j.parent_job_id ? <Link to={`/analyses/${encodeURIComponent(j.parent_job_id)}`}>{j.parent_job_id}</Link> : 'None'}</dd></dl></article>
      </section>
      <AnalysisConfiguration analysis={j.analysis} capture={j.capture} detectorDefinitions={detectorDefinitions} internalNetworks={strings(j.internal_networks)} sensorIds={strings(j.sensor_ids)}/>
      <AnalysisPCAPs jobId={j.id}/>
      </>}
      {j.status === 'COMPLETED' && j.dataset_id && (module !== 'c2' || workOpened) && (module === 'c2' ? <RoleControl><JobReanalysis key={j.id} job={j} visible={view === 'work'}/></RoleControl> : module === 'ddos_attack' ? <RoleControl><DDoSJobReanalysis key={j.id} job={j}/></RoleControl> : null)}
      {module === 'c2' && workOpened && <JobFlowReviewPanel key={`flow-review-${j.id}`} job={j} onInvestigate={investigate} visible={view === 'work'}/>}
      {((module === 'c2' && view === 'work') || detailsOwner === j.id) && <><section className="panel compact"><h2>State transitions</h2>{j.transitions?.length ? <ol className="timeline">{j.transitions.map((transition, index) => <li key={`${transition.to_status}-${transition.occurred_at}-${index}`}><strong>{transition.to_status}</strong><span>{fmt(transition.occurred_at)}</span><p>{transition.reason ?? 'No transition reason recorded'}{transition.from_status ? ` · from ${transition.from_status}` : ''}</p></li>)}</ol> : <p className="muted">No state transition history was recorded.</p>}</section></>}
    </>;
  }}</AsyncState>
    {/* Admission/history belong to the route, not the mutable source query. */}
    <RoleControl><AIInvestigationEntry key={`investigation-entry-${id}`} jobId={id} sourceAvailable={!q.isError && Boolean(q.data)} selection={investigation?.jobId === id ? investigation : undefined} visible={view === 'ai' || q.isError || (q.data?.analysis?.module ?? 'c2') !== 'c2'}/></RoleControl>
    {(!q.data || (q.data.analysis?.module ?? 'c2') === 'c2') && <RoleControl><JobInvestigationEntry key={`job-investigation-entry-${id}`} jobId={id} sourceAvailable={!q.isError && Boolean(q.data)} visible={view === 'ai' || q.isError}/></RoleControl>}
  </AppJobDetailOwner>;
}

const workflowPresentation = {
  NEEDS_REVIEW: { label: '미분석', description: '분석 필요', className: 'needs-review' },
  IN_REVIEW: { label: '분석 중', description: '분석가 검토 중', className: 'in-review' },
  ACTION_REQUIRED: { label: '조치 필요', description: 'C2 확인 후 대응 필요', className: 'action-required' },
  ACTION_IN_PROGRESS: { label: '조치 중', description: '후속 대응 진행 중', className: 'action-in-progress' },
  ACTION_COMPLETED: { label: '조치 완료', description: '후속 대응 완료', className: 'action-completed' },
  FALSE_POSITIVE: { label: '오탐 처리 완료', description: '오탐 판정 완료', className: 'false-positive' },
} as const;

function CandidateWorkflowBadge({ candidate }: { candidate: Candidate }) {
  const language = useReportLanguage();
  const english = { NEEDS_REVIEW: 'Needs review', IN_REVIEW: 'In review', ACTION_REQUIRED: 'Action required', ACTION_IN_PROGRESS: 'Action in progress', ACTION_COMPLETED: 'Action completed', FALSE_POSITIVE: 'False positive' };
  const fallback = candidate.current_verdict?.verdict === 'CONFIRMED_C2' ? 'ACTION_REQUIRED' : candidate.current_verdict?.verdict === 'FALSE_POSITIVE' ? 'FALSE_POSITIVE' : candidate.current_verdict?.verdict === 'UNDER_REVIEW' ? 'IN_REVIEW' : 'NEEDS_REVIEW';
  const presentation = workflowPresentation[candidate.workflow_status ?? fallback];
  return <span className={`workflow-badge ${presentation.className}`} title={language === 'ko' ? presentation.description : english[candidate.workflow_status ?? fallback]}>{language === 'ko' ? presentation.label : english[candidate.workflow_status ?? fallback]}</span>;
}

function CandidateTypeBadge({ candidate }: { candidate: Candidate }) {
  return candidate.candidate_kind === 'COMMUNICATION_STATUS' ? <small>통신 상태 후보</small> : null;
}

function CandidateThreatIntel({ assessment }: { assessment?: ThreatIntelAssessment }) {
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

function CandidateWorkflowSummary({ counts, onSelect }: { counts: WorkflowCounts; onSelect?: (workflowStatus: string) => void }) {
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
      ? <button type="button" className={className} key={workflowStatus} onClick={() => onSelect(workflowStatus)}>{content}</button>
      : <article className={className} key={workflowStatus}>{content}</article>;
  })}</section>;
}

type CandidateFilters = { severity: string; workflowStatus: string; minimumScore: string; tiFilter: string; includeSuppressed: boolean; sort: string };
const defaultCandidateFilters: CandidateFilters = { severity: '', workflowStatus: '', minimumScore: '0', tiFilter: '', includeSuppressed: false, sort: '-last_seen' };


type CandidateListState = CandidateFilters & { page: number };
function readCandidateList(params: URLSearchParams): CandidateListState {
  const minimumScore = params.get('minimum_score') ?? '0';
  return {
    page: listPage(params),
    severity: listEnum(params, 'severity', ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
    workflowStatus: listEnum(params, 'workflow_status', ['', 'NEEDS_REVIEW', 'IN_REVIEW', 'ACTION_REQUIRED', 'ACTION_IN_PROGRESS', 'ACTION_COMPLETED', 'FALSE_POSITIVE']),
    minimumScore,
    tiFilter: listEnum(params, 'ti_filter', ['', 'POSITIVE', 'MISP_MATCH', 'INCOMPLETE']),
    includeSuppressed: params.get('include_suppressed') === 'true',
    sort: listEnum(params, 'sort', ['-ti_priority', '-score', 'score', 'candidate_ip', '-last_seen', 'first_seen'], '-last_seen'),
  };
}
function writeCandidateList(value: CandidateListState): URLSearchParams {
  const params = new URLSearchParams();
  if (value.page !== 1) params.set('page', String(value.page));
  if (value.severity) params.set('severity', value.severity);
  if (value.workflowStatus) params.set('workflow_status', value.workflowStatus);
  if (value.minimumScore !== '0') params.set('minimum_score', value.minimumScore);
  if (value.tiFilter) params.set('ti_filter', value.tiFilter);
  if (value.includeSuppressed) params.set('include_suppressed', 'true');
  if (value.sort !== '-last_seen') params.set('sort', value.sort);
  return params;
}

function Candidates() {
  const preview = useCandidateQueueSelection('candidate-list-heading');
  const navigation = useResultSelection(readCandidateList, writeCandidateList);
  const { page, ...filters } = navigation.value;
  const [draftState, setDraftState] = useState({ signature: navigation.signature, filters });
  if (draftState.signature !== navigation.signature) setDraftState({ signature: navigation.signature, filters });
  const draft = draftState.signature === navigation.signature ? draftState.filters : filters;
  const setDraft = (next: CandidateFilters) => setDraftState({ signature: navigation.signature, filters: next });
  const setPage = (next: number) => navigation.apply({ ...filters, page: next });
  const setFilters = (next: CandidateFilters) => navigation.apply({ ...next, page: 1 }, !valid);
  const valid = navigation.unique && Number.isSafeInteger(page) && page > 0
    && !Object.values(filters).includes('!invalid')
    && /^\d+$/.test(filters.minimumScore)
    && Number(filters.minimumScore) >= 0 && Number(filters.minimumScore) <= 100
    && ['', 'true', 'false'].includes(navigation.params.get('include_suppressed') ?? '');
  const [selection, setSelection] = useState({ signature: navigation.signature, ids: new Set<string>() });
  if (selection.signature !== navigation.signature) setSelection({ signature: navigation.signature, ids: new Set() });
  const selected = selection.signature === navigation.signature ? selection.ids : new Set<string>();
  const setSelected = (next: Set<string> | ((current: Set<string>) => Set<string>)) => setSelection(current => ({ signature: navigation.signature, ids: typeof next === 'function' ? next(current.signature === navigation.signature ? current.ids : new Set()) : next }));
  const client = useQueryClient();
  const [bulkCommand, setBulkCommand] = useState<CandidateVerdict['verdict']>('UNDER_REVIEW');
  const [bulkNote, setBulkNote] = useState('');
  const [bulkNotice, setBulkNotice] = useState('');
  const q = useQuery<Page<Candidate>, Error>({
    queryKey: ['candidates', page, filters],
    enabled: valid,
    queryFn: () => {
      const parameters = new URLSearchParams({ page: String(page), page_size: '50', minimum_score: filters.minimumScore || '0', sort: filters.sort });
      if (filters.severity) parameters.set('severity', filters.severity);
      if (filters.workflowStatus) parameters.set('workflow_status', filters.workflowStatus);
      if (filters.tiFilter) parameters.set('ti_filter', filters.tiFilter);
      if (filters.includeSuppressed) parameters.set('include_suppressed', 'true');
      return api.get(`/candidates?${parameters}`);
    },
  });
  const listReturn = useListReturn(valid && !q.isPending, 'candidate-list-heading', q.data);
  useCandidateQueueReturn(preview, valid && !q.isPending, q.data);
  const bulk = useMutation({
    mutationFn: (request: { selection: typeof selection; command: CandidateVerdict['verdict']; note: string }) => api.post<{ succeeded: number; failed: number }>('/candidate-bulk-operations', {
      candidate_ids: [...request.selection.ids], command: request.command, confidence: 'HIGH', note: request.note,
    }),
    onSuccess: async (result, request) => {
      setBulkNotice(`${result.succeeded}건 처리 완료${result.failed ? ` · ${result.failed}건 실패` : ''}`);
      setSelection(current => current === request.selection ? { ...current, ids: new Set() } : current);
      await client.invalidateQueries({ queryKey: ['candidates'] });
    },
  });
  const clearSelection = () => setSelected(new Set());
  const applyFilters = (event: FormEvent<HTMLFormElement>) => { event.preventDefault(); setFilters({ ...draft, minimumScore: draft.minimumScore || '0' }); };
  const resetFilters = () => { setDraft(defaultCandidateFilters); setFilters(defaultCandidateFilters); };
  const selectWorkflow = (workflowStatus: string) => {
    const selected = { ...filters, workflowStatus };
    setDraft(selected);
    setFilters(selected);
  };
  return <><header><p className="eyebrow">DETECTION RESULTS</p><h1 {...listReturn.headingProps}>Candidates</h1><p className="muted">내부 탐지 점수와 외부 TI 근거를 분리해 비교하고 우선 조사 대상을 선택합니다.</p></header>{q.data?.workflow_counts && <CandidateWorkflowSummary counts={q.data.workflow_counts} onSelect={selectWorkflow} />}<form className="candidate-filters" onSubmit={applyFilters}><label>Severity<select value={draft.severity} onChange={event => setDraft({ ...draft, severity: event.target.value })}><option value="">Any</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select></label><label>처리 상태<select value={draft.workflowStatus} onChange={event => setDraft({ ...draft, workflowStatus: event.target.value })}><option value="">전체 상태</option><option value="NEEDS_REVIEW">미분석</option><option value="IN_REVIEW">분석 중</option><option value="ACTION_REQUIRED">조치 필요</option><option value="ACTION_IN_PROGRESS">조치 중</option><option value="ACTION_COMPLETED">조치 완료</option><option value="FALSE_POSITIVE">오탐 처리 완료</option></select></label><label>Minimum score<input type="number" min="0" max="100" value={draft.minimumScore} onChange={event => setDraft({ ...draft, minimumScore: event.target.value })} /></label><label>External TI<select value={draft.tiFilter} onChange={event => setDraft({ ...draft, tiFilter: event.target.value })}><option value="">전체</option><option value="POSITIVE">양성 신호만</option><option value="MISP_MATCH">MISP 일치만</option><option value="INCOMPLETE">정보 부족만</option></select></label><label>Sort candidates<select value={draft.sort} onChange={event => setDraft({ ...draft, sort: event.target.value })}><option value="-ti_priority">외부 TI 근거 강한 순</option><option value="-score">Score: high to low</option><option value="score">Score: low to high</option><option value="candidate_ip">IP address</option><option value="-last_seen">Most recently seen</option><option value="first_seen">First seen</option></select></label><label className="check"><input type="checkbox" checked={draft.includeSuppressed} onChange={event => setDraft({ ...draft, includeSuppressed: event.target.checked })} />Include suppressed candidates</label><button>Apply filters</button><button type="button" className="secondary" onClick={resetFilters}>Reset</button></form>{(selected.size > 0 || bulk.isPending || bulk.error) && <RoleControl minimum="ANALYST"><form className="panel compact bulk-toolbar" aria-label="Candidate 일괄 처리" onSubmit={event => { event.preventDefault(); if (valid && selected.size && !bulk.isPending) bulk.mutate({ selection, command: bulkCommand, note: bulkNote }); }}><strong>{selected.size}개 선택</strong><label>빠른 판정<select value={bulkCommand} onChange={event => setBulkCommand(event.target.value as CandidateVerdict['verdict'])}><option value="UNDER_REVIEW">검토 시작</option><option value="CONFIRMED_C2">확정 C2</option><option value="FALSE_POSITIVE">오탐</option></select></label><label>공통 메모<input required maxLength={5000} value={bulkNote} onChange={event => setBulkNote(event.target.value)} /></label><RoleControl minimum="ANALYST"><button disabled={!valid || !selected.size || !bulkNote.trim() || bulk.isPending}>{bulk.isPending ? '처리 중…' : '선택 처리'}</button></RoleControl><button type="button" className="secondary" onClick={clearSelection}>선택 해제</button>{bulk.error && <p role="alert" className="error-text">{bulk.error.message}</p>}</form></RoleControl>}{bulkNotice && <p role="status">{bulkNotice}</p>}<div className={`candidate-queue${preview.selected ? ' is-selected' : ''}`}><div>{!valid ? <p role="alert">Invalid list filters. Correct the filters or reset the list.</p> : <AsyncState query={q} empty={data => items(data).length === 0}>{data => <><div className="table-wrap"><table aria-label="C2 candidates"><thead><tr><th><input type="checkbox" aria-label="현재 페이지 전체 선택" checked={items(data).length > 0 && items(data).every(candidate => selected.has(candidate.id))} onChange={event => setSelected(event.target.checked ? new Set(items(data).map(candidate => candidate.id)) : new Set())} /></th><th>Candidate</th><th>Score</th><th>External TI</th><th>처리 상태</th><th>Protocol / port · Hosts / sensors</th><th>Primary evidence</th></tr></thead><tbody>{items(data).map(candidate => { const hosts = candidateHosts(candidate); const sensors = candidateSensors(candidate); const protocols = strings(candidate.protocols); const ports = numbers(candidate.ports); const evidence = candidateEvidence(candidate); return <tr key={candidate.id}><td><input type="checkbox" aria-label={`${candidate.candidate_ip} 선택`} checked={selected.has(candidate.id)} onChange={event => setSelected(current => { const next = new Set(current); if (event.target.checked) next.add(candidate.id); else next.delete(candidate.id); return next; })} /></td><td><Link {...listReturn.linkProps(candidate.id)} to={`/candidates/${encodeURIComponent(candidate.id)}`}>{candidate.candidate_ip}</Link><button type="button" className="secondary" aria-label={`Preview candidate ${candidate.candidate_ip}`} {...preview.buttonProps(candidate.id)}>Preview</button><CandidateTypeBadge candidate={candidate}/><small className={candidate.severity.toLowerCase()}>{candidate.severity}</small>{(candidate.occurrence_count ?? 1) > 1 && <small>{candidate.occurrence_count}회 탐지 · 중복 {candidate.duplicate_count ?? (candidate.occurrence_count ?? 1) - 1}건 통합</small>}</td><td className="queue-score">{candidate.score}</td><td className="queue-ti"><CandidateQueueTI assessment={candidate.ti_assessment} /></td><td><CandidateWorkflowBadge candidate={candidate} /></td><td>{protocols.length ? protocols.join(', ') : 'Unknown'}<small>{ports.length ? `Ports ${ports.join(', ')}` : 'No ports reported'} · Hosts {hosts.length || candidate.distinct_internal_hosts || 0} · Sensors {sensors.length} · {evidence.length}건의 탐지 신호 · Observed {fmt(candidate.first_seen)} to {fmt(candidate.last_seen)}</small></td><td title={evidence[0]?.type}>{evidenceLabel(evidence[0]?.type)}</td></tr>; })}</tbody></table></div></>}</AsyncState>}{valid && q.data && (q.data.total === undefined || q.data.page === undefined || q.data.page_size === undefined ? <p className="muted">Candidate total not reported</p> : <div className="pagination"><span>Candidates {q.data.items.length ? (q.data.page - 1) * q.data.page_size + 1 : 0}–{q.data.items.length ? Math.min(q.data.page * q.data.page_size, q.data.total) : 0} of {q.data.total}</span><div className="row-actions"><button type="button" className="secondary" disabled={q.data.page <= 1} onClick={() => setPage(Math.max(1, q.data!.page! - 1))}>Previous candidates</button><button type="button" className="secondary" disabled={q.data.page * q.data.page_size >= q.data.total} onClick={() => setPage(q.data!.page! + 1)}>Next candidates</button></div></div>)}</div>{preview.opened && <ResultDetailPanel focusOnSelection={!preview.restoring} selection={preview.selected} onClose={preview.close} returnFocus={preview.returnFocus}>{preview.selected && <CandidateQueuePreview key={preview.selected} id={preview.selected} onOpenFull={preview.depart}/>}</ResultDetailPanel>}</div></>;
}

function CandidatePagination({ data, page, onPage, language = 'en' }: { language?: 'en' | 'ko'; data: Page<Candidate>; page: number; onPage: (page: number) => void }) {
  const pageSize = data.page_size ?? 50;
  const total = data.total ?? items(data).length;
  const current = data.page ?? page;
  const first = total === 0 ? 0 : (current - 1) * pageSize + 1;
  return <div className="pagination"><span>{language === 'ko' ? '후보' : 'Candidates'} {first}–{Math.min(current * pageSize, total)} {language === 'ko' ? '/ 전체' : 'of'} {total}</span><div className="row-actions"><button type="button" className="secondary" disabled={current <= 1} onClick={() => onPage(Math.max(1, current - 1))}>{language === 'ko' ? '이전 후보' : 'Previous candidates'}</button><button type="button" className="secondary" disabled={current * pageSize >= total} onClick={() => onPage(current + 1)}>{language === 'ko' ? '다음 후보' : 'Next candidates'}</button></div></div>;
}

function CandidateEnrichmentPanel({ candidate, onUpdated, visible = true }: { candidate: Candidate; onUpdated: () => Promise<unknown>; visible?: boolean }) {
  const [verdict, setVerdict] = useState<CandidateVerdict['verdict']>('UNDER_REVIEW');
  const [confidence, setConfidence] = useState<CandidateVerdict['confidence']>('MEDIUM');
  const [note, setNote] = useState('');
  const [actionNote, setActionNote] = useState('');
  const [eventId, setEventId] = useState('');
  const [notice, setNotice] = useState('');
  const verdictMutation = useMutation({
    mutationFn: () => api.post(`/candidates/${encodeURIComponent(candidate.id)}/verdicts`, { verdict, confidence, note: note.trim() }),
    onSuccess: async () => {
      setNotice('Candidate verdict recorded');
      setNote('');
      await onUpdated();
    },
  });
  const actionMutation = useMutation({
    mutationFn: (status: 'IN_PROGRESS' | 'COMPLETED') => api.post(`/candidates/${encodeURIComponent(candidate.id)}/actions`, { status, note: actionNote.trim() }),
    onSuccess: async () => {
      setNotice('후속 대응 조치 상태가 저장되었습니다');
      setActionNote('');
      await onUpdated();
    },
  });
  const threatIntelMutation = useMutation({
    mutationFn: () => api.post(`/candidates/${encodeURIComponent(candidate.id)}/threat-intelligence/lookups`, {}),
    onSuccess: async () => {
      setNotice('Threat intelligence lookup completed');
      await onUpdated();
    },
  });
  const mispMutation = useMutation({
    mutationFn: () => api.post(
      `/candidates/${encodeURIComponent(candidate.id)}/misp-exports`,
      eventId.trim() ? { event_id: eventId.trim() } : {},
    ),
    onSuccess: async () => {
      setNotice('MISP ip-src attribute exported');
      await onUpdated();
    },
  });
  const threatIntel = candidate.threat_intelligence;
  const verdictHistory = candidate.verdict_history ?? [];
  const actionHistory = candidate.action_history ?? [];
  const mispExports = candidate.misp_exports ?? [];
  const errors = [verdictMutation.error, actionMutation.error, threatIntelMutation.error, mispMutation.error].filter(Boolean) as Error[];
  const currentVerdict = typeof candidate.current_verdict?.verdict === 'string' ? candidate.current_verdict.verdict : '';
  const currentVerdictLabel = currentVerdict === 'CONFIRMED_C2' ? '확정 C2' : currentVerdict === 'FALSE_POSITIVE' ? '오탐' : '검토 중';
  if (!visible) return <div aria-label="Candidate validation status">
    {[verdictMutation, actionMutation, threatIntelMutation, mispMutation].some(mutation => mutation.isPending) && <p role="status">Candidate validation operation pending…</p>}
    {errors.length > 0 && <p role="alert" className="error-text">{errors.map(error => error.message).join(', ')}</p>}
    {notice && <p role="status">{notice}</p>}
  </div>;
  return <section className="panel compact candidate-enrichment" aria-labelledby="candidate-validation-title">
    <div className="section-heading"><div><p className="eyebrow">ANALYST WORKFLOW</p><h2 id="candidate-validation-title">판정 및 외부 검증</h2></div>{currentVerdict && <span className={`badge verdict-${currentVerdict.toLowerCase()}`}>{currentVerdictLabel}</span>}</div>
    <div className="grid compact">
      <RoleControl minimum="ANALYST"><form className="subpanel" onSubmit={event => { event.preventDefault(); verdictMutation.mutate(); }}>
        <h3>Analyst verdict</h3>
        <label>Candidate verdict<select value={verdict} onChange={event => setVerdict(event.target.value as CandidateVerdict['verdict'])}><option value="UNDER_REVIEW">Under review</option><option value="CONFIRMED_C2">Confirmed C2</option><option value="FALSE_POSITIVE">False positive</option></select></label>
        <label>Verdict confidence<select value={confidence} onChange={event => setConfidence(event.target.value as CandidateVerdict['confidence'])}><option value="LOW">Low</option><option value="MEDIUM">Medium</option><option value="HIGH">High</option><option value="CONFIRMED">Confirmed</option></select></label>
        <label>Verdict note<textarea required minLength={1} maxLength={2000} value={note} onChange={event => setNote(event.target.value)} placeholder="Record the evidence supporting this verdict" /></label>
        <RoleControl minimum="ANALYST"><button disabled={!note.trim() || verdictMutation.isPending}>{verdictMutation.isPending ? '저장 중…' : '판정 저장'}</button></RoleControl>
      </form></RoleControl>
      <div className="subpanel">
        <div className="section-heading"><div><h3>외부 위협 인텔리전스</h3>{threatIntel && <span className={`workflow-badge ti-${(threatIntel.status ?? 'COMPLETED').toLowerCase()}`}>{threatIntelStatusLabel(threatIntel)}</span>}</div><RoleControl minimum="ANALYST"><button className="secondary" disabled={threatIntelMutation.isPending} onClick={() => threatIntelMutation.mutate()}>{threatIntelMutation.isPending ? '조회 중…' : '외부 TI 다시 조회'}</button></RoleControl></div>
        <p className="analyst-guardrail">외부 평판은 판단 근거이며 자동 확정하지 않습니다. 네트워크 행위 근거와 함께 분석가가 Confirm 여부를 결정하세요.</p>
        {!threatIntel && <p className="muted">구성된 VirusTotal, AbuseIPDB, MISP를 후보 생성 직후 자동 조회합니다.</p>}
        {threatIntel && <><p className="muted">{threatIntel.status === 'PENDING' ? `조회 요청 ${fmt(threatIntel.fetched_at)}` : `최근 조회 ${fmt(threatIntel.fetched_at)}`}</p><div className="ti-grid">{Object.entries(threatIntel.providers).map(([provider, result]) => <article key={provider} className="ti-card"><strong>{provider === 'virustotal' ? 'VirusTotal' : provider === 'abuseipdb' ? 'AbuseIPDB' : provider === 'misp' ? 'MISP' : provider}</strong>{result.status === 'PENDING' ? <p className="muted">조회 대기 중</p> : result.status === 'NOT_CONFIGURED' ? <p className="muted">Provider 설정 없음</p> : result.status !== 'OK' ? <p className="error-text">{result.error ?? 'Provider lookup failed'}{result.retry_after && ` · Retry-After ${result.retry_after}s`}</p> : provider === 'virustotal' ? <dl><dt>악성</dt><dd>악성 {result.malicious ?? '기록 없음'}</dd><dt>의심</dt><dd>{result.suspicious ?? '기록 없음'}</dd><dt>평판</dt><dd>{result.reputation ?? '기록 없음'}</dd></dl> : provider === 'abuseipdb' ? <dl><dt>Abuse 신뢰도</dt><dd>Abuse 신뢰도 {result.abuse_confidence_score ?? '기록 없음'}%</dd><dt>신고 수</dt><dd>{result.total_reports ?? '기록 없음'}</dd><dt>국가</dt><dd>{result.country_code ?? 'Unknown'}</dd></dl> : <dl><dt>일치 Attribute</dt><dd>최대 100건 중 {result.attribute_count ?? '기록 없음'}개</dd><dt>이벤트</dt><dd>MISP 이벤트 {result.event_count ?? '기록 없음'}개</dd><dt>Event ID</dt><dd>{result.matches?.map(match => match.event_id).filter(Boolean).join(', ') || '없음'}</dd></dl>}</article>)}</div></>}
      </div>
    </div>
    {currentVerdict === 'CONFIRMED_C2' && <section className="subpanel candidate-action-panel" aria-labelledby="candidate-action-title">
      <div className="section-heading"><div><h3 id="candidate-action-title">후속 대응 조치</h3><p className="muted">판정은 확정 C2로 보존하고 실제 차단·격리 결과를 별도로 기록합니다.</p></div><CandidateWorkflowBadge candidate={candidate} /></div>
      {candidate.action_status !== 'COMPLETED' && <><label>조치 내용<textarea required minLength={1} maxLength={5000} value={actionNote} onChange={event => setActionNote(event.target.value)} placeholder="격리, 차단, 티켓 처리 등 실제 대응 내용을 기록하세요" /></label><div className="row-actions">{candidate.action_status !== 'IN_PROGRESS' && <RoleControl minimum="ANALYST"><button type="button" className="secondary" disabled={!actionNote.trim() || actionMutation.isPending} onClick={() => actionMutation.mutate('IN_PROGRESS')}>조치 시작</button></RoleControl>}<RoleControl minimum="ANALYST"><button type="button" disabled={!actionNote.trim() || actionMutation.isPending} onClick={() => actionMutation.mutate('COMPLETED')}>조치 완료</button></RoleControl></div></>}
      {candidate.current_action?.completed_at && <p className="muted">완료 시각 {fmt(candidate.current_action.completed_at)} · {candidate.current_action.created_by}</p>}
      <h4>조치 이력</h4>
      {actionHistory.length === 0 ? <p className="muted">기록된 후속 조치가 없습니다.</p> : <ul className="history-list">{[...actionHistory].reverse().map(item => <li key={item.id}><strong>{item.status === 'PENDING' ? '조치 필요' : item.status === 'IN_PROGRESS' ? '조치 중' : '조치 완료'}</strong><span>{fmt(item.created_at)} · {item.created_by}</span><p>{item.note}</p></li>)}</ul>}
    </section>}
    <div className="grid compact">
      <RoleControl minimum="ADMIN"><form className="subpanel" onSubmit={event => { event.preventDefault(); mispMutation.mutate(); }}>
        <h3>MISP event integration</h3>
        <p className="muted">Only analyst-confirmed C2 candidates can be exported as an <code>ip-src</code> attribute by an administrator. Repeated exports to the same event are deduplicated.</p>
        <label>MISP event ID<input maxLength={100} pattern="[A-Za-z0-9-]+" value={eventId} onChange={event => setEventId(event.target.value)} placeholder="서버 기본 Event 사용" /></label>
        <RoleControl minimum="ADMIN"><button disabled={currentVerdict !== 'CONFIRMED_C2' || mispMutation.isPending}>{mispMutation.isPending ? '전송 중…' : 'MISP로 전송'}</button></RoleControl>
        {currentVerdict !== 'CONFIRMED_C2' && <p className="muted">Record a Confirmed C2 verdict before exporting.</p>}
      </form></RoleControl>
      <div className="subpanel"><h3>Decision and export history</h3>{verdictHistory.length === 0 && mispExports.length === 0 ? <p className="muted">No analyst decisions or MISP exports have been recorded.</p> : <ul className="history-list">{[...verdictHistory].reverse().map(item => <li key={item.id ?? `${String(item.verdict)}-${item.created_at}`}><strong>{typeof item.verdict === 'string' ? item.verdict.replace(/_/g, ' ') : 'Invalid verdict data'}</strong><span>{item.confidence} · {fmt(item.created_at)} · {item.created_by}</span><p>{item.note}</p></li>)}{[...mispExports].reverse().map(item => <li key={item.id ?? `${item.event_id}-${item.created_at}`}><strong>MISP {item.status}</strong><span>Event {item.event_id} · {fmt(item.created_at)} · {item.created_by}</span>{item.error && <p className="error-text">{item.error}</p>}</li>)}</ul>}</div>
    </div>
    {errors.length > 0 && <p role="alert" className="error-text">{errors.map(error => error.message).join(', ')}</p>}
    {notice && <p role="status">{notice}</p>}
  </section>;
}

function CandidateAIAnalysis({ candidate, visible = true }: { candidate: Candidate; visible?: boolean }) {
  const runs = useQuery<List<AIRun>, Error>({
    queryKey: ['ai-runs', candidate.job_id],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(candidate.job_id ?? '')}/ai-runs`),
    enabled: visible && Boolean(candidate.job_id),
  });
  const latestRun = items(runs.data)[0];
  const assessments = useQuery<List<AIAssessment>, Error>({
    queryKey: ['ai-assessments', latestRun?.id],
    queryFn: () => api.get(`/ai-runs/${encodeURIComponent(latestRun?.id ?? '')}/assessments`),
    enabled: visible && Boolean(latestRun?.id),
  });
  const assessment = items(assessments.data).find(item => item.candidate_id === candidate.id);
  const error = runs.error ?? assessments.error;
  if (!visible) return error ? <p role="alert">AI 판정을 조회할 수 없습니다. {error.message}</p> : null;
  return <section className="panel compact" aria-labelledby="candidate-ai-analysis-heading">
    <div className="section-heading"><div><p className="eyebrow">LATEST VALIDATED RUN</p><h2 id="candidate-ai-analysis-heading">AI C2 판정</h2></div>{latestRun && <span className={`badge ${latestRun.status === 'COMPLETED' ? 'low' : 'medium'}`}>{latestRun.status}</span>}</div>
    {(runs.isLoading || assessments.isLoading) && <p className="muted">AI 판정을 불러오는 중…</p>}
    {error && <p role="alert">AI 판정을 조회할 수 없습니다. {error.message}</p>}
    {!latestRun && !runs.isLoading && !error && <p className="muted">저장된 AI 판정이 없습니다. AI 미평가는 정상 판정이 아닙니다.</p>}
    {assessment && <article className="ai-assessment-card"><div className="header-actions"><strong>{assessment.assessment.candidate.verdict}</strong><span>신뢰도 {Math.round(assessment.assessment.candidate.confidence * 100)}%</span></div><p>{assessment.assessment.candidate.summary_ko}</p>{assessment.assessment.supporting_factors.map(factor => <div className="ai-factor" key={`${assessment.id}-${factor.title}`}><strong>{factor.title}</strong><p>{factor.explanation}</p><div className="config-tags">{factor.evidence_ids.map(evidenceId => <code className="config-tag" key={evidenceId}>{evidenceId}</code>)}</div></div>)}</article>}
    {!assessment && !assessments.isLoading && latestRun?.status === 'COMPLETED' && <p className="muted">최신 Run에 이 후보의 AI 판정이 없습니다.</p>}
  </section>;
}

function CandidateDetail() {
  const { id } = useParams();
  return <CandidateDetailOwner key={id} id={id} />;
}

function CandidateDetailOwner({ id }: { id?: string }) {
  const client = useQueryClient();
  const [identifierOpen, setIdentifierOpen] = useState(false);

  const returnFocus = useRef<HTMLElement | null>(null);
  const candidateAuthority = useRef({ current: true });
  useEffect(() => () => { candidateAuthority.current.current = false; }, []);
  const candidateAvailable = () => {
    const state = client.getQueryState<Candidate, Error>(['candidate', id]);
    return Boolean(state?.data && state.data.id === id && state.data.evidence === q.data?.evidence && state.data.job_id === q.data?.job_id && state.data.candidate_ip === q.data?.candidate_ip && !(state.error instanceof ApiError && [403, 404, 410].includes(state.error.status)));
  };
  const selectDetail = (value: string, trigger = document.activeElement as HTMLElement, resume = false) => {
    if (!candidateAvailable()) return;
    if (!candidateAuthority.current.current) candidateAuthority.current = { current: true };
    returnFocus.current = trigger;

    if (resume) detailNavigation.resume();
    else setSelection(value);
  };
  const navigate = useNavigate();
  const [notice, setNotice] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const exportGeneration = useRef(0);
  useEffect(() => () => { exportGeneration.current += 1; }, []);
  const q = useQuery<Candidate, Error>({
    queryKey: ['candidate', id],
    queryFn: () => api.get(`/candidates/${encodeURIComponent(id ?? '')}`),
    refetchInterval: query => query.state.data?.threat_intelligence?.status === 'PENDING' ? 1000 : false,
  });
  const unavailable = q.error instanceof ApiError && [403, 404, 410].includes(q.error.status);
  const detailNavigation = useCandidateDetailSelection(q.data, unavailable, returnFocus);
  const { selection: requestedSelection, select: setSelection, evidenceInvalid, bucketPage, changeBucketPage: setBucketPage } = detailNavigation;
  if (unavailable || detailNavigation.retiredSelection) candidateAuthority.current.current = false;
  const authority = candidateAuthority.current;
  const selection = unavailable ? undefined : requestedSelection;

  const exportPcap = useMutation({
    mutationFn: async () => {
      const generation = ++exportGeneration.current;
      const exportAuthority = captureAuthentication();
      return runPcapExportLifecycle(
        { job_id: q.data?.job_id, candidate_id: id },
        {
          create: body => api.post('/pcap-exports', body),
          poll: path => api.get(path),
          // Named-session work is never cancelled automatically on retirement.
          cancel: path => exportAuthority.authKind === 'session' || !currentAuthentication(exportAuthority) ? Promise.resolve(undefined) : api.post(path, {}),
          download: api.download,
          isCurrent: () => generation === exportGeneration.current && currentAuthentication(exportAuthority),
          onStatus: value => {
            if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
            const progress = value.progress?.percent;
            setNotice(`Candidate PCAP ${value.status.toLowerCase()}${progress === undefined ? '' : ` (${progress}%)`}.`);
          },
        },
      );
    },
    onSuccess: created => setNotice(pcapDownloadNotice(created, 'candidate PCAP')),
  });
  const reanalyze = useMutation({ mutationFn: () => api.post(`/analysis-jobs/${encodeURIComponent(q.data?.job_id ?? '')}/reanalyze`, { idempotency_key: idempotencyKey() }), onSuccess: () => setNotice('Reanalysis created') });
  const addToAllowlist = useMutation({ 
    mutationFn: (body: unknown) => api.post('/allowlist', body), 
    onSuccess: () => setNotice('Added to allowlist') 
  });
  const deleteCandidate = useMutation({
    mutationFn: (token: { current: boolean }) => {
      if (!candidateAvailable()) token.current = false;
      if (!token.current) throw new Error('Candidate unavailable. Select the candidate again.');
      return api.delete(`/candidates/${encodeURIComponent(id ?? '')}`);
    },
    onSuccess: (_result, token) => {
      setConfirmDelete(false);
      if (token.current && candidateAvailable()) navigate('/candidates');
      else setNotice('Candidate deletion completed for the retired selection.');
    }
  });
  useEffect(() => {
    if (!unavailable && !detailNavigation.retiredSelection) return;
    if (!deleteCandidate.isPending) setConfirmDelete(false);
  }, [unavailable, detailNavigation.retiredSelection, deleteCandidate.isPending]);
  const renderCandidate = (candidate: Candidate) => {
    const hosts = candidateHosts(candidate);
    const sensors = candidateSensors(candidate);
    const protocols = strings(candidate.protocols);
    const ports = numbers(candidate.ports);
    const domains = strings(candidate.domains);
    const evidence = candidateEvidence(candidate);
    const adjustments = Array.isArray(candidate.adjustments) ? candidate.adjustments : [];
    const buckets = Array.isArray(candidate.traffic_buckets) ? candidate.traffic_buckets : [];
    const traffic = numbers(candidate.traffic_series).length ? numbers(candidate.traffic_series) : buckets.map(bucket => bucket.packets);
    const freshnessAlert = q.error && <p role="alert" className="warning">{unavailable ? 'Candidate unavailable; retained summary is historical.' : 'Candidate refresh failed; retained result may be stale.'} {q.error.message} <button type="button" onClick={() => q.refetch()}>Retry candidate</button></p>;
    return <div className="candidate-result">
      {!selection && freshnessAlert}
      <header className="header-actions"><div><p className="eyebrow">CANDIDATE DETAIL</p><h1>{candidate.candidate_ip}</h1><span className={`badge ${candidate.severity.toLowerCase()}`}>{candidate.score} · {candidate.severity}</span>{candidate.candidate_kind === 'COMMUNICATION_STATUS' && <span className="badge">통신 상태 후보</span>}<details className="candidate-identifier" open={identifierOpen} onToggle={event => setIdentifierOpen(event.currentTarget.open)}><summary>Candidate identifier</summary>{identifierOpen && <p className="record-id">Candidate {candidate.id}</p>}</details></div>{candidate.job_id && <Link to={`/analyses/${encodeURIComponent(candidate.job_id ?? '')}`}>View source analysis</Link>}</header>
      <section className="panel compact" aria-label="Candidate result summary">
        <CandidateWorkflowBadge candidate={candidate}/>{(candidate.ti_assessment || !candidate.threat_intelligence) && <CandidateThreatIntel assessment={candidate.ti_assessment}/>}
        {candidate.threat_intelligence && <p>{threatIntelStatusLabel(candidate.threat_intelligence)}</p>}
        <div className="metrics compact">
          <article><strong>{candidate.flow_count ?? '기록 없음'}</strong><span>흐름</span></article>
          <article><strong>{candidate.packet_count ?? '기록 없음'}</strong><span>패킷</span></article>
          <article><strong>{formatBytes(candidate.byte_count)}</strong><span>통신량</span></article>
          <article><strong>{evidence.length}</strong><span>보존 탐지 신호</span></article>
        </div>
        <ul>{evidence.slice(0, 3).map((item, index) => <li key={index}>{item.description ?? evidenceLabel(item.type)}</li>)}</ul>
        {evidence.flatMap((item, index) => strings(item.warnings).map((warning, warningIndex) => <p className="warning" title={warning} key={`${index}-${warningIndex}`}>{evidenceWarningLabel(warning)}</p>))}
        <p>다음 확인: 탐지 근거를 선택하여 관측 사실과 한계를 검토하세요.</p>
      </section>
      <nav className="candidate-navigation" aria-label="Candidate detail selection" tabIndex={-1}>
        {detailNavigation.deferredSelection && <button type="button" onClick={event => selectDetail(detailNavigation.deferredSelection!, event.currentTarget, true)}>Open requested detail</button>}
        {evidence.slice(0, 3).map((item, index) => <button key={index} type="button" disabled={unavailable} aria-expanded={!evidenceInvalid && selection === `evidence-${index}`} aria-controls="candidate-selected-detail" onClick={() => selectDetail(`evidence-${index}`)}>근거 {index + 1} · {evidenceLabel(item.type)}</button>)}
        {evidence.length > 3 && <label className="candidate-evidence-selector">전체 근거 {evidence.length}개<select aria-label="Evidence selection" disabled={unavailable} value={!evidenceInvalid && selection?.startsWith('evidence-') ? selection.slice(9) : ''} onChange={event => { if (event.target.value !== '') selectDetail(`evidence-${event.target.value}`, event.currentTarget); }}><option value="">근거 선택 / Select evidence</option>{evidence.map((item, index) => <option key={index} value={index}>근거 {index + 1} · {evidenceLabel(item.type)}</option>)}</select></label>}
        {['Traffic buckets', 'Network context', 'AI assessment', '판정 및 외부 검증', 'Flow review', '점수 조정 및 작업', 'Raw candidate'].map(label => <button type="button" key={label} disabled={unavailable} aria-expanded={selection === label} aria-controls="candidate-selected-detail" onClick={() => selectDetail(label)}>{label}</button>)}
      </nav>
      <section className="panel compact"><h2>Traffic over time</h2>{traffic.length ? <MiniChart values={traffic} label="Traffic over time"/> : <p className="muted">No traffic series was retained for this candidate.</p>}</section>
      <ResultDetailPanel suspended={confirmDelete} selection={selection} onClose={() => setSelection(undefined)} returnFocus={returnFocus}>
      {selection && freshnessAlert}
      {selection === 'Traffic buckets' && <section className="panel">{buckets.length > 0 && <div className="table-wrap"><table aria-label="Candidate traffic buckets"><thead><tr><th>Bucket start</th><th>Flows</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>{buckets.slice(bucketPage * 50, (bucketPage + 1) * 50).map(bucket => <tr key={bucket.start}><td>{fmt(bucket.start)}</td><td>{bucket.flows}</td><td>{bucket.packets}</td><td>{formatBytes(bucket.bytes)}</td></tr>)}</tbody></table></div>}<div className="pagination"><span>Buckets {buckets.length ? bucketPage * 50 + 1 : 0}–{Math.min((bucketPage + 1) * 50, buckets.length)} of {buckets.length}</span><button type="button" disabled={bucketPage === 0} onClick={() => setBucketPage(bucketPage - 1)}>Previous traffic buckets</button><button type="button" disabled={(bucketPage + 1) * 50 >= buckets.length} onClick={() => setBucketPage(bucketPage + 1)}>Next traffic buckets</button></div></section>}
      {selection === 'Network context' && <section className="panel"><h2>Network context</h2><dl><dt>Protocols</dt><dd>{formatValue(protocols)}</dd><dt>Service ports</dt><dd>{formatValue(ports)}</dd><dt>Domains</dt><dd>{formatValue(domains)}</dd><dt>First observed</dt><dd>{fmt(candidate.first_seen)}</dd><dt>Last observed</dt><dd>{fmt(candidate.last_seen)}</dd><dt>Internal hosts</dt><dd>{formatValue(hosts)}</dd><dt>Sensors</dt><dd>{formatValue(sensors)}</dd><dt>Related attack targets</dt><dd>{formatValue(candidate.related_attack_targets)}</dd></dl></section>}
      {selection === 'Raw candidate' && <section className="panel"><h2>Retained candidate record</h2><pre aria-label="Retained candidate JSON">{JSON.stringify(candidate, null, 2)}</pre></section>}
      <CandidateAIAnalysis candidate={candidate} visible={selection === 'AI assessment'}/>
      <CandidateEnrichmentPanel candidate={candidate} visible={selection === '판정 및 외부 검증'} onUpdated={async () => { await q.refetch(); }} />
      <FlowReviewPanel candidate={candidate} available={!unavailable} visible={selection === 'Flow review'} navigation={detailNavigation}/>
      {evidenceInvalid && <p role="status">Selected evidence is no longer available. Select the retained evidence again.</p>}
      {!evidenceInvalid && selection?.startsWith('evidence-') && <section className="panel compact detection-evidence"><h2>탐지 근거</h2>{evidence.length ? evidence.map((item, index) => selection === `evidence-${index}` && <article className="evidence detailed" key={`${item.detector ?? item.type}-${index}`}><div className="evidence-heading"><strong title={item.type}>{evidenceLabel(item.type)}</strong><small title={item.detector}>{detectorLabel(item.detector)}{item.version ? ` · v${item.version}` : ''}</small></div><span className="evidence-score">+{formatValue(item.contribution ?? item.score ?? item.raw_score)}</span><p>{item.description ?? '기록된 탐지 근거 설명이 없습니다.'}</p><dl><dt>원시 점수</dt><dd>{formatValue(item.raw_score)}</dd><dt>신뢰도</dt><dd>{typeof item.confidence !== 'number' ? '기록 없음' : `${Math.round(item.confidence * 100)}%`}</dd><dt>관측 시각</dt><dd>{fmt(item.first_seen)} – {fmt(item.last_seen)}</dd><dt>호스트</dt><dd>{formatValue(item.hosts)}</dd><dt>센서</dt><dd>{formatValue(item.sensors)}</dd></dl>{item.metrics && Object.keys(item.metrics).length > 0 && <EvidenceMetrics metrics={item.metrics}/>} {strings(item.warnings).map(warning => <p className="warning" title={warning} key={warning}>{evidenceWarningLabel(warning)}</p>)}</article>) : <p className="muted">기록된 탐지 근거가 없습니다.</p>}</section>}
      <section className={selection === '점수 조정 및 작업' ? "panel compact" : undefined}>{selection === '점수 조정 및 작업' && <><h2>점수 조정</h2>{adjustments.length ? <ul className="adjustments">{adjustments.map((adjustment, index) => <li key={`${adjustment.kind}-${index}`}><strong className={adjustment.points < 0 ? 'critical' : 'low'}>{adjustment.points > 0 ? '+' : ''}{adjustment.points}</strong><span title={String(adjustment.kind)}>{adjustmentLabel(adjustment.kind)} · {adjustment.explanation}</span></li>)}</ul> : <p className="muted">적용된 점수 조정이 없습니다.</p>}<div className="actions">
        <RoleControl minimum="ANALYST"><button disabled={!candidate.job_id || exportPcap.isPending} onClick={() => exportPcap.mutate()}>{exportPcap.isPending ? 'Requesting export…' : 'Export candidate PCAP'}</button></RoleControl>
        <RoleControl minimum="ANALYST"><button className="secondary" disabled={!candidate.job_id || reanalyze.isPending} onClick={() => reanalyze.mutate()}>{reanalyze.isPending ? 'Creating reanalysis…' : 'Reanalyze'}</button></RoleControl>
        <RoleControl minimum="ANALYST"><button className="secondary" disabled={addToAllowlist.isPending} onClick={() => addToAllowlist.mutate({value: candidate.candidate_ip, type: 'IP', description: `Added from candidate ${candidate.id}`})}>
          {addToAllowlist.isPending ? 'Adding to allowlist…' : 'Add to Allowlist'}
        </button></RoleControl>
        <RoleControl minimum="ANALYST"><button className="danger" disabled={deleteCandidate.isPending} onClick={() => { if (authority.current) setConfirmDelete(true); }}>
          Delete candidate
        </button></RoleControl>
      </div></>}{[exportPcap, reanalyze, addToAllowlist, deleteCandidate].some(mutation => mutation.isPending) && <p role="status">Candidate operation pending…</p>}{(exportPcap.error || reanalyze.error || addToAllowlist.error || deleteCandidate.error) && <p role="alert" className="error-text">{[exportPcap.error?.message, reanalyze.error?.message, addToAllowlist.error?.message, deleteCandidate.error?.message].filter(Boolean).join(', ')}</p>}{notice && <p role="status">{notice}</p>}</section>
      </ResultDetailPanel>
      {confirmDelete && <CandidateDeleteConfirmation pending={deleteCandidate.isPending} onCancel={() => { deleteCandidate.reset(); setConfirmDelete(false); }}><h2 id="delete-candidate-title">Delete candidate permanently</h2><p>This removes {candidate.candidate_ip} from the analysis results. This action cannot be undone.</p>{deleteCandidate.error && <p role="alert" className="error-text">{deleteCandidate.error.message}</p>}<div className="actions"><button className="danger" disabled={deleteCandidate.isPending} onClick={() => deleteCandidate.mutate(authority)}>{deleteCandidate.isPending ? 'Deleting…' : 'Delete permanently'}</button><button data-cancel type="button" className="secondary" disabled={deleteCandidate.isPending} onClick={() => { deleteCandidate.reset(); setConfirmDelete(false); }}>Cancel</button></div></CandidateDeleteConfirmation>}
    </div>;
  };
  return q.data ? renderCandidate(q.data) : <div className="candidate-result"><details className="candidate-identifier" open={identifierOpen} onToggle={event => setIdentifierOpen(event.currentTarget.open)}><summary>Candidate identifier</summary>{identifierOpen && <p className="record-id">Candidate {id}</p>}</details><AsyncState query={q}>{renderCandidate}</AsyncState></div>;
}

type FlowFilterDraft = { candidateIp: string; direction: string; protocol: string; port: string; sourcePort: string; destinationPort: string; payloadOnly: boolean };
type FlowFilterSet = { include: FlowFilterDraft[]; exclude: FlowFilterDraft[] };

const newFlowFilter = (payloadOnly = false): FlowFilterDraft => ({ candidateIp: '', direction: '', protocol: '', port: '', sourcePort: '', destinationPort: '', payloadOnly });
const defaultFlowFilters = (): FlowFilterSet => ({ include: [newFlowFilter(true)], exclude: [] });

function serializedFlowFilter(filter: FlowFilterDraft) {
  return Object.fromEntries(Object.entries({ candidate_ip: filter.candidateIp.trim(), direction: filter.direction, protocol: filter.protocol.trim(), port: filter.port ? Number(filter.port) : undefined, source_port: filter.sourcePort ? Number(filter.sourcePort) : undefined, destination_port: filter.destinationPort ? Number(filter.destinationPort) : undefined, has_payload: filter.payloadOnly || undefined }).filter(([, value]) => value !== '' && value !== undefined));
}

function flowFilterTokens(filter: FlowFilterDraft) {
  return [
    filter.candidateIp.trim(),
    filter.direction,
    filter.protocol.trim().toUpperCase(),
    filter.port && `Service :${filter.port}`,
    filter.sourcePort && `Source :${filter.sourcePort}`,
    filter.destinationPort && `Destination :${filter.destinationPort}`,
    filter.payloadOnly && 'Has payload',
  ].filter(Boolean) as string[];
}

function FlowFilterGroup({ kind, index, filter, onChange, onRemove }: { kind: 'Filter' | 'Filter out'; index: number; filter: FlowFilterDraft; onChange: (filter: FlowFilterDraft) => void; onRemove: () => void }) {
  const prefix = `${kind} ${index + 1}`;
  const tokens = flowFilterTokens(filter);
  return <fieldset className={`flow-filter-group ${kind === 'Filter out' ? 'exclude' : 'include'}`}><legend className="sr-only">{prefix}</legend><div className="flow-filter-card-heading"><div className="flow-filter-card-title"><span>{kind === 'Filter out' ? 'EXCLUDE' : 'INCLUDE'}</span><strong>{String(index + 1).padStart(2, '0')}</strong></div><div className="flow-filter-tokens" aria-label={`${prefix} summary`}>{tokens.length ? tokens.map(token => <span key={token}>{token}</span>) : <span className="empty">No conditions yet</span>}</div><button type="button" className="flow-filter-remove" aria-label={`Remove ${prefix}`} title={`Remove ${prefix}`} onClick={onRemove}>×</button></div><div className="flow-filter-primary"><label><span>Endpoint IP / CIDR</span><input aria-label={`${prefix} endpoint IP or CIDR`} value={filter.candidateIp} onChange={event => onChange({ ...filter, candidateIp: event.target.value })} placeholder="203.0.113.10 or /24" /></label><label><span>Protocol</span><input aria-label={`${prefix} protocol`} value={filter.protocol} onChange={event => onChange({ ...filter, protocol: event.target.value })} placeholder="TCP, UDP…" /></label><label><span>Service port</span><input aria-label={`${prefix} external service port`} value={filter.port} onChange={event => onChange({ ...filter, port: event.target.value })} type="number" min="0" max="65535" placeholder="Any" /></label><label className="flow-filter-toggle"><input aria-label={`${prefix} payload only`} type="checkbox" checked={filter.payloadOnly} onChange={event => onChange({ ...filter, payloadOnly: event.target.checked })} /><span>Has payload</span></label></div><details className="flow-filter-advanced"><summary><span>Advanced conditions</span><small>Direction · Source port · Destination port</small></summary><div><label><span>Direction</span><select aria-label={`${prefix} direction`} value={filter.direction} onChange={event => onChange({ ...filter, direction: event.target.value })}><option value="">Any direction</option>{directions.map(direction => <option key={direction}>{direction}</option>)}</select></label><label><span>Source port</span><input aria-label={`${prefix} source port`} value={filter.sourcePort} onChange={event => onChange({ ...filter, sourcePort: event.target.value })} type="number" min="0" max="65535" placeholder="Any" /></label><label><span>Destination port</span><input aria-label={`${prefix} destination port`} value={filter.destinationPort} onChange={event => onChange({ ...filter, destinationPort: event.target.value })} type="number" min="0" max="65535" placeholder="Any" /></label></div></details></fieldset>;
}

function JobFlowReviewPanel({ job, onInvestigate, visible = true }: { job: Job; visible?: boolean; onInvestigate: (ip: string, side: InvestigationSelection['side']) => void }) {
  const jobId = job.id;
  const trafficSelection = readTrafficSelection(job);
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const [draft, setDraft] = useState<FlowFilterSet>(defaultFlowFilters);
  const [filters, setFilters] = useState<FlowFilterSet>(defaultFlowFilters);
  const [page, setPage] = useState(1);
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState('');
  const [exportError, setExportError] = useState('');
  const exportGeneration = useRef(0);
  useEffect(() => {
    exportGeneration.current += 1;
    setDraft(defaultFlowFilters());
    setFilters(defaultFlowFilters());
    setPage(1);
    setExportNotice('');
    setExportError('');
    return () => {
      // Invalidate every request-local callback. The lifecycle's shared
      // cancel-once guard then acknowledges and cancels an active export once.
      exportGeneration.current += 1;
    };
  }, [jobId]);
  const query = useQuery<Page<FlowRecordReview>, Error>({
    queryKey: ['job-flows', jobId, filters, page],
    queryFn: () => {
      const parameters = new URLSearchParams({ page: String(page), page_size: '50' });
      filters.include.map(serializedFlowFilter).filter(filter => Object.keys(filter).length).forEach(filter => parameters.append('include_filter', JSON.stringify(filter)));
      filters.exclude.map(serializedFlowFilter).filter(filter => Object.keys(filter).length).forEach(filter => parameters.append('exclude_filter', JSON.stringify(filter)));
      return api.get(`/analysis-jobs/${encodeURIComponent(jobId)}/flows?${parameters.toString()}`);
    },
  });
  const applyFilters = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setExportNotice('');
    setExportError('');
    setPage(1);
    setFilters({ include: draft.include.map(filter => ({ ...filter })), exclude: draft.exclude.map(filter => ({ ...filter })) });
  };
  const resetFilters = () => {
    setExportNotice('');
    setExportError('');
    setDraft(defaultFlowFilters());
    setFilters(defaultFlowFilters());
    setPage(1);
  };
  const filtersDirty = JSON.stringify(draft) !== JSON.stringify(filters);
  const downloadFilteredCapture = async () => {
    const generation = ++exportGeneration.current;
      const exportAuthority = captureAuthentication();
    setExporting(true);
    setExportNotice('');
    setExportError('');
    try {
      const includeFilters = filters.include.map(serializedFlowFilter).filter(filter => Object.keys(filter).length);
      const excludeFilters = filters.exclude.map(serializedFlowFilter).filter(filter => Object.keys(filter).length);
      const exported = await runPcapExportLifecycle(
        { job_id: jobId, include_filters: includeFilters, exclude_filters: excludeFilters },
        {
          create: body => api.post('/pcap-exports', body),
          poll: path => api.get(path),
          // Named-session work is never cancelled automatically on retirement.
          cancel: path => exportAuthority.authKind === 'session' || !currentAuthentication(exportAuthority) ? Promise.resolve(undefined) : api.post(path, {}),
          download: api.download,
          isCurrent: () => generation === exportGeneration.current && currentAuthentication(exportAuthority),
          onStatus: value => {
            if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
            const progress = value.progress?.percent;
            setExportNotice(`Filtered capture ${value.status.toLowerCase()}${progress === undefined ? '' : ` (${progress}%)`}.`);
          },
        },
      );
      if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
      setExportNotice(pcapDownloadNotice(exported, 'filtered capture'));
    } catch (error) {
      if (generation !== exportGeneration.current || !currentAuthentication(exportAuthority)) return;
      setExportError(error instanceof Error ? error.message : 'Filtered capture download failed.');
    } finally {
      if (generation === exportGeneration.current) setExporting(false);
    }
  };
  return <section className={visible ? "panel compact" : undefined} aria-label={visible ? undefined : "Flow operation status"}><TrafficReanalysisActions job={job} intentOwner={JSON.stringify([draft, filters])} selection={{ include_filters: filters.include.map(serializedFlowFilter).filter(filter => Object.keys(filter).length), exclude_filters: filters.exclude.map(serializedFlowFilter).filter(filter => Object.keys(filter).length) }} visible={visible}/>{visible && <><h2>All analysis flows</h2>{trafficSelection && <><p>{t('This table reviews only this child’s selected traffic; it does not preview the full original source.', '이 표는 자식 작업에서 선택된 트래픽만 검토하며 전체 원본을 미리 보여주지 않습니다.')}</p><p>{t('New criteria replace the selection against the original retained source, not just this child’s rows.', '새 조건은 이 자식 작업의 행이 아니라 보존된 원본 전체에 대해 선택을 대체합니다.')}</p><Link to={`/analyses/${encodeURIComponent(trafficSelection.source_job_id)}`}>{t('Review original traffic to choose replacement criteria', '원본 트래픽에서 대체 조건 검토')}</Link></>}<p className="muted">Build a focused review queue, then remove known noise. Conditions inside each group are combined.</p><form className="flow-filter-builder" onSubmit={applyFilters}><section className="flow-filter-section include"><div className="flow-filter-heading"><div><span className="flow-filter-eyebrow">MATCH ANY GROUP</span><h3>Include flows</h3><p className="muted">Narrow the review queue to relevant traffic. Up to 20 groups.</p></div><button type="button" className="flow-filter-add" aria-label="Add filter" disabled={draft.include.length >= 20} onClick={() => setDraft(current => ({ ...current, include: [...current.include, newFlowFilter()] }))}><span>+</span> Add group</button></div>{draft.include.map((filter, index) => <FlowFilterGroup key={`include-${index}`} kind="Filter" index={index} filter={filter} onChange={updated => setDraft(current => ({ ...current, include: current.include.map((item, itemIndex) => itemIndex === index ? updated : item) }))} onRemove={() => setDraft(current => ({ ...current, include: current.include.filter((_, itemIndex) => itemIndex !== index) }))} />)}{draft.include.length === 0 && <div className="flow-filter-empty"><strong>No include filters</strong><span>All flows will be considered before exclusions.</span></div>}</section><section className="flow-filter-section exclude"><div className="flow-filter-heading"><div><span className="flow-filter-eyebrow">REMOVE ANY MATCH</span><h3>Filter out patterns</h3><p className="muted">Hide known noise, infrastructure, or reviewed traffic. Up to 20 patterns.</p></div><button type="button" className="flow-filter-add exclude" aria-label="Add filter out" disabled={draft.exclude.length >= 20} onClick={() => setDraft(current => ({ ...current, exclude: [...current.exclude, newFlowFilter()] }))}><span>+</span> Add pattern</button></div>{draft.exclude.map((filter, index) => <FlowFilterGroup key={`exclude-${index}`} kind="Filter out" index={index} filter={filter} onChange={updated => setDraft(current => ({ ...current, exclude: current.exclude.map((item, itemIndex) => itemIndex === index ? updated : item) }))} onRemove={() => setDraft(current => ({ ...current, exclude: current.exclude.filter((_, itemIndex) => itemIndex !== index) }))} />)}{draft.exclude.length === 0 && <div className="flow-filter-empty exclude"><strong>No filter-out patterns configured</strong><span>Add trusted IPs, CIDRs, or protocol patterns to remove noise.</span></div>}</section><div className="flow-filter-toolbar"><div><span className={`flow-filter-state ${filtersDirty ? 'dirty' : ''}`}>{filtersDirty ? 'Unapplied changes' : 'Filters applied'}</span><small>{draft.include.length} include · {draft.exclude.length} exclude groups</small></div><div className="actions"><button type="button" className="secondary" onClick={resetFilters}>Reset</button><button disabled={!filtersDirty}>Apply filters</button></div></div></form><div className="flow-export-actions"><div><strong>Filtered packet capture</strong><p className="muted">Exports decoded packets using the last applied filters. Payload-only applies per packet.</p></div><RoleControl minimum="ANALYST"><button type="button" disabled={exporting} onClick={downloadFilteredCapture}>{exporting ? 'Preparing capture…' : 'Download filtered capture'}</button></RoleControl></div></>}{exporting && !visible && !exportNotice && <p role="status">Preparing capture…</p>}{exportNotice && <p role="status" className="success">{exportNotice}</p>}{exportError && <p role="alert" className="error">{exportError}</p>}<AsyncState query={query} empty={data => items(data).length === 0}>{data => <><div className="table-wrap"><table aria-label={visible ? "Analysis flows" : "Flow operation status"}>{visible && <thead><tr><th>Observed</th><th>Direction</th><th>Endpoints</th><th>Protocol</th><th>Volume</th><th>Payload features</th><th>Current label</th><th>Review</th></tr></thead>}<tbody>{items(data).map(flow => <FlowReviewRow key={flow.flow_id} flow={flow} onInvestigate={onInvestigate} visible={visible} />)}</tbody></table></div>{visible && <FlowPagination data={data} page={page} onPage={setPage}/>}</>}</AsyncState></section>;
}

function FlowPagination({ data, page, onPage }: { data: Page<FlowRecordReview>; page: number; onPage: (page: number) => void }) {
  const pageSize = data.page_size ?? 50;
  const total = data.total ?? items(data).length;
  const current = data.page ?? page;
  return <div className="pagination"><span>Flows {(current - 1) * pageSize + 1}–{Math.min(current * pageSize, total)} of {total}</span><div className="row-actions"><button type="button" className="secondary" disabled={page <= 1} onClick={() => onPage(Math.max(1, page - 1))}>Previous flows</button><button type="button" className="secondary" disabled={page * pageSize >= total} onClick={() => onPage(page + 1)}>Next flows</button></div></div>;
}

function useFlowOwnerLifetime() {
  const lifetime = useRef(false);
  useLayoutEffect(() => {
    // StrictMode replays setup; real remounts get a different lifetime ref.
    lifetime.current = true;
    // Revoke before destination layout callbacks, not just passive cleanup.
    return () => { lifetime.current = false; };
  }, []);
  return lifetime;
}

type FlowAuthority = { current: boolean; sourceCurrent?: () => boolean };
function flowAuthorityCurrent(authority?: FlowAuthority) {
  if (!authority) return true;
  if (authority.current && authority.sourceCurrent && !authority.sourceCurrent()) authority.current = false;
  return authority.current;
}
type RetainedFlowOwner = { key: string; flow: FlowRecordReview; scope: string; page: number; authority: FlowAuthority; retention: { pinned: boolean; pending: boolean } };

function FlowReviewPanel({ candidate, navigation, visible = true, available = true }: { candidate: Candidate; navigation: ReturnType<typeof useCandidateDetailSelection>; visible?: boolean; available?: boolean }) {
  const client = useQueryClient();
  const lifetime = useFlowOwnerLifetime();
  const page = navigation.page;
  const [selected, setSelected] = useState<string>();
  const restoredIntent = useRef('');

  // Retain operation owners independently of the current query page and presentation.
  const [owners, setOwners] = useState<RetainedFlowOwner[]>([]);
  const currentOwners = useRef(owners);
  const updateOwners = useCallback((update: (current: RetainedFlowOwner[]) => RetainedFlowOwner[]) => {
    const next = update(currentOwners.current);
    currentOwners.current = next;
    setOwners(next);
  }, []);
  const [capacityNotice, setCapacityNotice] = useState('');
  const scope = JSON.stringify([candidate.id, candidate.job_id, candidate.candidate_ip]);
  const retentionChanged = useCallback(() => {
    updateOwners(current => {
      const kept = current.filter(owner => owner.key === selected || owner.retention.pinned);
      current.filter(owner => !kept.includes(owner)).forEach(owner => { owner.authority.current = false; });
      return kept.length === current.length ? current : kept;
    });
  }, [selected, updateOwners]);
  const releaseOwner = (owner: RetainedFlowOwner) => {
    if (owner.retention.pending) return;
    owner.authority.current = false;
    updateOwners(current => current.filter(item => item !== owner));
    if (selected === owner.key) { setSelected(undefined); navigation.changeFlow(); }
    setCapacityNotice('');
  };
  const query = useQuery<Page<FlowRecordReview>, Error>({
    queryKey: ['candidate-flows', candidate.job_id, candidate.candidate_ip, page],
    queryFn: () => api.get(`/analysis-jobs/${encodeURIComponent(candidate.job_id ?? '')}/flows?candidate_ip=${encodeURIComponent(candidate.candidate_ip)}&page=${page}&page_size=50`),
    enabled: visible && available && Boolean(candidate.job_id),
  });
  const sourceUnavailable = query.error instanceof ApiError && [403, 404, 410].includes(query.error.status);
  if (navigation.flow && (sourceUnavailable || (query.isSuccess && (!items(query.data).some(flow => flow.flow_id === navigation.flow && flow.job_id === candidate.job_id) || (query.data?.page !== undefined && query.data.page !== page))))) navigation.retireFlowEntry(navigation.entryKey);

  const historyRetired = navigation.flowEntryRetired(navigation.entryKey);
  const newAuthority = (flow: FlowRecordReview): FlowAuthority => ({ current: true, sourceCurrent: () => {
    const source = client.getQueryState<Candidate, Error>(['candidate', candidate.id]);
    const flows = client.getQueryState<Page<FlowRecordReview>, Error>(['candidate-flows', candidate.job_id, candidate.candidate_ip, page]);
    const retired = (error: Error | null | undefined) => error instanceof ApiError && [403, 404, 410].includes(error.status);
    return Boolean(lifetime.current && source?.data && source.data.job_id && source.data.evidence === candidate.evidence && JSON.stringify([source.data.id, source.data.job_id, source.data.candidate_ip]) === scope &&
      !retired(source.error) && flows?.data && (flows.data.page === undefined || flows.data.page === page) && !retired(flows.error) && items(flows.data).some(item => item.flow_id === flow.flow_id && item.job_id === flow.job_id));
  } });
  // Revocation is separate from operation lifetime. Never reauthorize a captured callback.
  for (const owner of owners) {
    if (!available || !candidate.job_id || owner.scope !== scope || sourceUnavailable || !flowAuthorityCurrent(owner.authority) ||
        (owner.page === page && query.isSuccess && !items(query.data).some(flow => flow.flow_id === owner.flow.flow_id && flow.job_id === owner.flow.job_id))) {
      owner.authority.current = false;

    }
  }
  const inspect = (flow: FlowRecordReview, explicit = true) => {
    const nextAuthority = newAuthority(flow);
    if (!available || sourceUnavailable || !candidate.job_id || flow.job_id !== candidate.job_id || (query.data?.page !== undefined && query.data.page !== page) || !flowAuthorityCurrent(nextAuthority)) return;
    const key = JSON.stringify([scope, flow.flow_id]);
    if (!explicit && historyRetired) return;
    const liveOwners = currentOwners.current;
    const retained = liveOwners.filter(owner => owner.key === key || owner.retention.pinned);
    const existing = retained.find(owner => owner.key === key);
    if (!existing && retained.length >= 8) {
      setCapacityNotice('Limit: 8 retained flow reviews. Acknowledge a result or explicitly discard an idle draft to release space. Pending work cannot be released.');
      return;
    }
    liveOwners.filter(owner => !retained.includes(owner)).forEach(owner => { owner.authority.current = false; });
    updateOwners(() => existing ? retained.map(owner => owner === existing ? { ...owner, page, authority: flowAuthorityCurrent(owner.authority) ? owner.authority : nextAuthority } : owner)
      : [...retained, { key, flow, scope, page, authority: nextAuthority, retention: { pinned: false, pending: false } }]);
    setCapacityNotice('');
    setSelected(key);
    if (explicit) navigation.changeFlow(flow.flow_id, page, historyRetired);
  };
  useEffect(() => {
    const intent = JSON.stringify([scope, page, navigation.flow, navigation.entryKey]);
    if (!visible || !navigation.flow) { restoredIntent.current = ''; return; }
    if (!query.data || restoredIntent.current === intent) return;
    restoredIntent.current = intent;
    const flow = items(query.data).find(item => item.flow_id === navigation.flow && item.job_id === candidate.job_id);
    if (flow) inspect(flow, false);
  });
  const selectedKey = navigation.flow ? JSON.stringify([scope, navigation.flow]) : undefined;
  const flowMissing = visible && navigation.flow && query.data && (!items(query.data).some(flow => flow.flow_id === navigation.flow && flow.job_id === candidate.job_id) || (query.data.page !== undefined && query.data.page !== page) || historyRetired);
  return <section className={visible ? "panel compact" : undefined}>
    {visible && <><h2>Flow review</h2><p className="muted">Inspect a retained payload only when needed, then record an analyst verdict. C2 labels can create a reusable, non-reversible payload signature for future analyses.</p>
      {!candidate.job_id ? <p>The source analysis is unavailable, so its flows cannot be reviewed.</p> : <AsyncState query={query} empty={data => items(data).length === 0}>{data => <>
        <div className="table-wrap"><table aria-label="Candidate flows"><thead><tr><th>Observed</th><th>Endpoints</th><th>Current label</th><th>Review</th></tr></thead><tbody>{items(data).map(flow => <tr key={flow.flow_id}>
          <td>{fmt(flow.timestamp)}</td><td>{flow.source_ip} → {flow.destination_ip}<small>{flow.protocol} · {flow.direction}</small></td><td>{flow.current_label?.verdict ?? 'Unreviewed'}</td>
          <td><button type="button" aria-expanded={selectedKey === JSON.stringify([scope, flow.flow_id])} onClick={() => inspect(flow)}>Inspect flow {flow.flow_id}</button></td>
        </tr>)}</tbody></table></div><FlowPagination data={data} page={page} onPage={next => { setSelected(undefined); navigation.changeFlow(undefined, next); }}/>
      </>}</AsyncState>}
    </>}
    {visible && <p aria-label="Flow review retention">{owners.length} of 8 retained flow reviews. All source flow pages remain available.</p>}
    {capacityNotice && <p role="alert">{capacityNotice}</p>}
    {flowMissing && <p role="status">Selected flow is not available on this source page. Select a retained flow explicitly.</p>}
    <div className="table-wrap"><table aria-label="Selected candidate flow">{owners.map(owner => {
      // Refresh label presentation, not the retained operation/draft or its latched authority.
      const currentFlow = available && owner.authority.current && owner.scope === scope && owner.page === page && query.isSuccess && (query.data.page === undefined || query.data.page === page)
        ? items(query.data).find(flow => flow.flow_id === owner.flow.flow_id && flow.job_id === owner.flow.job_id)
        : undefined;
      const flow = currentFlow ? { ...owner.flow, current_label: currentFlow.current_label } : owner.flow;
      return <tbody key={owner.key} aria-label={`Retained flow review ${owner.flow.flow_id}`}><FlowReviewRow flow={flow} authority={owner.authority} retention={owner.retention} onRetentionChange={retentionChanged} onRelease={() => releaseOwner(owner)} candidateIp={candidate.candidate_ip} visible={visible && !historyRetired && selectedKey === owner.key && owner.page === page && owner.authority.current}/></tbody>;
    })}</table></div>
  </section>;
}

function FlowReviewRow({ flow, candidateIp, onInvestigate, visible = true, authority, retention, onRetentionChange, onRelease }: { retention?: RetainedFlowOwner['retention']; onRetentionChange?: () => void; onRelease?: () => void; authority?: FlowAuthority; visible?: boolean; flow: FlowRecordReview; candidateIp?: string; onInvestigate?: (ip: string, side: InvestigationSelection['side']) => void }) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const lifetime = useFlowOwnerLifetime();
  // Also fence job-flow rows, which have no candidate source authority token.
  const authorityCurrent = (token?: FlowAuthority) => lifetime.current && flowAuthorityCurrent(token);
  const [verdict, setVerdict] = useState<'C2' | 'BENIGN'>();
  const [confidence, setConfidence] = useState<'CONFIRMED' | 'HIGH' | 'MEDIUM'>('HIGH');
  const [note, setNote] = useState('');
  const [createSignature, setCreateSignature] = useState(true);
  const [signatureName, setSignatureName] = useState('');
  const [notice, setNotice] = useState('');
  const requireAuthority = (token?: FlowAuthority) => { if (!authorityCurrent(token)) throw new Error('Flow source changed or unavailable. Select the flow again.'); };
  const admitted = useRef(new Set<string>());
  const admit = (kind: string, token: FlowAuthority | undefined, operation: () => void) => {
    if (!authorityCurrent(token) || admitted.current.has(kind)) return;
    admitted.current.add(kind);
    if (retention) { retention.pending = true; retention.pinned = true; }
    operation();
  };
  const preview = useMutation<PayloadPreview, Error, FlowAuthority | undefined>({
    mutationFn: token => { requireAuthority(token); return api.get(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/flows/${encodeURIComponent(flow.flow_id)}/payload-preview`); },
    onSettled: () => { admitted.current.delete('preview'); },
  });
  const guidance = useMutation<DetectionGuidance, Error, FlowAuthority | undefined>({
    mutationFn: token => { requireAuthority(token); return api.get(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/flows/${encodeURIComponent(flow.flow_id)}/detection-guidance`); },
    onSettled: () => { admitted.current.delete('guidance'); },
  });
  const guidedReanalysis = useMutation<Job, Error, FlowAuthority | undefined>({
    mutationFn: token => { requireAuthority(token); return api.post(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/reanalyze`, {
      idempotency_key: idempotencyKey(),
      ...guidance.data?.recommended_reanalysis,
    }); },
    onSuccess: (created, token) => { if (authorityCurrent(token)) navigate(`/analyses/${encodeURIComponent(created.id)}`); else setNotice('Source flow reanalysis created; source selection retired.'); },
    onSettled: () => { admitted.current.delete('reanalysis'); },
  });
  const label = useMutation<{ label: FlowLabel; signature?: PayloadSignature | null }, Error, FlowAuthority | undefined>({
    mutationFn: token => { requireAuthority(token); return api.post(`/analysis-jobs/${encodeURIComponent(flow.job_id)}/flow-labels`, {
      flow_id: flow.flow_id,
      verdict,
      confidence,
      note,
      create_signature: verdict === 'C2' && createSignature,
      signature_name: verdict === 'C2' && createSignature ? signatureName : undefined,
      signature_description: verdict === 'C2' && createSignature ? note : '',
    }); },
    onSuccess: (result, token) => {
      setNotice(result.signature ? `C2 label and signature "${result.signature.name}" saved.` : `${result.label.verdict} label saved.`);
      if (result.label.verdict === 'C2') admit('guidance', token, () => guidance.mutate(token));
      setVerdict(undefined);
      setNote('');
      client.invalidateQueries({ queryKey: ['candidate-flows', flow.job_id] });
      client.invalidateQueries({ queryKey: ['job-flows', flow.job_id] });
      client.invalidateQueries({ queryKey: ['payload-signatures'] });
    },
    onSettled: () => { admitted.current.delete('label'); },
  });
  const pending = admitted.current.size > 0 || preview.isPending || guidance.isPending || label.isPending || guidedReanalysis.isPending;
  const dirty = Boolean(verdict || note);
  const pinned = pending || dirty || Boolean(preview.data || preview.error || guidance.data || guidance.error || label.error || guidedReanalysis.error || notice);
  if (retention) { retention.pinned = pinned; retention.pending = pending; }
  useEffect(() => { onRetentionChange?.(); }, [pinned, pending, onRetentionChange]);
  const releaseControl = onRelease && <button type="button" disabled={pending} onClick={() => { if (!pending) onRelease(); }}>{dirty ? 'Discard draft and release' : 'Acknowledge and release'} {flow.flow_id}</button>;
  const startReview = (nextVerdict: 'C2' | 'BENIGN') => {
    if (label.isPending || !authorityCurrent(authority)) return;
    label.reset();
    setNotice('');
    setVerdict(nextVerdict);
    setCreateSignature(nextVerdict === 'C2');
    if (nextVerdict === 'C2' && !signatureName) setSignatureName(`${flow.protocol} ${flow.external_ip ?? candidateIp ?? 'unknown'} payload`);
  };
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (label.isPending || !authorityCurrent(authority)) return;
    admit('label', authority, () => label.mutate(authority));
  };
  if (!visible) return pinned ? <tr><td colSpan={8}>
    <small>{flow.job_id} · {flow.flow_id}{authority && !authority.current ? ' · Source selection retired; no new actions.' : ''}</small>
    {dirty && <p>Draft retained for {flow.flow_id}.</p>}
    {(preview.isPending || guidance.isPending) && <p role="status">{flow.flow_id} · Reading…</p>}
    {preview.error && <p role="alert">{preview.error.message}</p>}{guidance.error && <p role="alert">{guidance.error.message}</p>}
    {releaseControl}
    {(label.isPending || guidedReanalysis.isPending) && <p role="status">{flow.flow_id} · {label.isPending ? 'Saving…' : 'Creating reanalysis…'}</p>}
    {label.error && <p role="alert">{label.error.message}</p>}{guidedReanalysis.error && <p role="alert">{guidedReanalysis.error.message}</p>}{notice && <p role="status">{notice}</p>}
  </td></tr> : null;
  return <Fragment>
    {releaseControl && <tr><td colSpan={8}>{releaseControl}</td></tr>}
    <tr>
      <td>{fmt(flow.timestamp)}<small>{flow.sensor_id ?? 'Unknown sensor'}</small></td>
      <td><code>{flow.direction}</code></td>
      <td><code>{flow.source_ip}:{flow.source_port ?? '–'}</code>{onInvestigate && <RoleControl minimum="ANALYST"><button type="button" className="secondary investigate-ip-button" aria-label={`Investigate source ${flow.source_ip}`} onClick={() => onInvestigate(flow.source_ip, 'source')}>출발 IP 조사 / Investigate source</button></RoleControl>}<small>→ {flow.destination_ip}:{flow.destination_port ?? '–'}</small>{onInvestigate && <RoleControl minimum="ANALYST"><button type="button" className="secondary investigate-ip-button" aria-label={`Investigate destination ${flow.destination_ip}`} onClick={() => onInvestigate(flow.destination_ip, 'destination')}>도착 IP 조사 / Investigate destination</button></RoleControl>}</td>
      <td>{flow.protocol}<small>External service {flow.service_port ?? 'unknown'}</small></td>
      <td>{(flow.packet_count ?? 0).toLocaleString()} packets<small>{formatBytes(flow.total_bytes)}</small></td>
      <td>{flow.has_payload ? <><span>{formatBytes(flow.payload_length)}</span><small>entropy {formatValue(flow.payload_entropy)} · printable {flow.payload_printable_ratio === undefined ? 'unknown' : `${Math.round(flow.payload_printable_ratio * 100)}%`}</small><small className="hash-value">SHA-256 {flow.payload_hash?.slice(0, 16)}… · SimHash {flow.payload_simhash ?? 'unavailable'}</small></> : <span className="muted">No payload</span>}</td>
      <td>{flow.current_label ? <><span className={`badge ${flow.current_label.verdict === 'C2' ? 'critical' : 'low'}`}>{flow.current_label.verdict}</span><small>{flow.current_label.confidence} · {fmt(flow.current_label.created_at)}</small><small>{flow.current_label.note}</small></> : <span className="muted">Unreviewed</span>}</td>
      <td><div className="row-actions"><button type="button" className="secondary" disabled={!flow.has_payload || preview.isPending} aria-label={`Preview payload ${flow.flow_id}`} onClick={() => admit('preview', authority, () => preview.mutate(authority))}>{preview.isPending ? 'Loading…' : 'Preview payload'}</button><RoleControl minimum="ANALYST"><button type="button" className="danger" disabled={label.isPending} aria-label={`Mark C2 ${flow.flow_id}`} onClick={() => startReview('C2')}>Mark C2</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="secondary" disabled={label.isPending} aria-label={`Mark benign ${flow.flow_id}`} onClick={() => startReview('BENIGN')}>Mark benign</button></RoleControl>{flow.current_label?.verdict === 'C2' && <button type="button" className="secondary" disabled={guidance.isPending} aria-label={`탐지 조정 가이드 ${flow.flow_id}`} onClick={() => admit('guidance', authority, () => guidance.mutate(authority))}>{guidance.isPending ? '가이드 계산 중…' : '탐지 조정 가이드'}</button>}</div></td>
    </tr>
    {(preview.data || preview.error) && <tr className="expanded-row"><td colSpan={8}><section aria-label={`Payload preview ${flow.flow_id}`} className="payload-preview"><div className="header-actions"><div><strong>Explicit payload preview</strong><small>{preview.data ? `${preview.data.sample_bytes} of ${preview.data.payload_length ?? preview.data.sample_bytes} bytes${preview.data.truncated ? ' (truncated)' : ''}` : 'Preview unavailable'}</small></div><button type="button" className="secondary" onClick={() => preview.reset()}>Close preview</button></div>{preview.error ? <p role="alert" className="error-text">{preview.error.message}</p> : <><p><strong>ASCII</strong></p><pre>{preview.data?.payload_ascii}</pre><p><strong>Hex</strong></p><pre>{preview.data?.payload_hex}</pre></>}</section></td></tr>}
    {verdict && <tr className="expanded-row"><td colSpan={8}><RoleControl minimum="ANALYST"><form className="flow-review-form" onSubmit={submit}><h3>Record {verdict} verdict</h3><div className="grid"><label>Confidence<select value={confidence} onChange={event => setConfidence(event.target.value as typeof confidence)}><option>CONFIRMED</option><option>HIGH</option><option>MEDIUM</option></select></label><label>Analyst note<textarea value={note} onChange={event => setNote(event.target.value)} maxLength={5000} rows={3} required /></label></div>{verdict === 'C2' && <fieldset><legend>Future detection</legend><label className="check"><input type="checkbox" checked={createSignature} onChange={event => setCreateSignature(event.target.checked)} disabled={!flow.has_payload} />Create payload signature</label>{createSignature && <label>Signature name<input value={signatureName} onChange={event => setSignatureName(event.target.value)} maxLength={200} required /></label>}<p className="muted">Exact payload matches alert at high confidence. Structural matches remain monitor-only and keep protocol, direction, and service-port guards.</p></fieldset>}{label.error && <p role="alert" className="error-text">{label.error.message}</p>}<div className="actions"><button disabled={label.isPending}>{label.isPending ? 'Saving…' : `Save ${verdict} label`}</button><button type="button" className="secondary" onClick={() => setVerdict(undefined)}>Cancel</button></div></form></RoleControl></td></tr>}
    {(guidance.data || guidance.error) && <tr className="expanded-row"><td colSpan={8}><DetectionGuidancePanel headingId={`detection-guidance-${flow.flow_id}`} guidance={guidance.data} error={guidance.error} reanalyzing={guidedReanalysis.isPending} reanalysisError={guidedReanalysis.error} onReanalyze={() => admit('reanalysis', authority, () => guidedReanalysis.mutate(authority))} onClose={() => guidance.reset()} /></td></tr>}
    {notice && <tr className="expanded-row"><td colSpan={8}><p role="status">{notice}</p></td></tr>}
  </Fragment>;
}

function DetectionGuidancePanel({ headingId, guidance, error, reanalyzing, reanalysisError, onReanalyze, onClose }: { headingId: string; guidance?: DetectionGuidance; error?: Error | null; reanalyzing: boolean; reanalysisError?: Error | null; onReanalyze: () => void; onClose: () => void }) {
  return <section className="detection-guidance" aria-labelledby={headingId}><div className="header-actions"><div><h3 id={headingId}>탐지 조정 가이드</h3><p className="muted">수동 C2 판정을 동일 분석 데이터에 다시 대입해 실제 탐지 근거와 최소 점수 조정을 계산했습니다.</p></div><button type="button" className="secondary" onClick={onClose}>가이드 닫기</button></div>{error ? <p role="alert" className="error-text">{error.message}</p> : guidance && <><div className="guidance-score"><strong>{guidance.initially_detected ? '최초 분석에서 탐지됨' : '최초 분석 미탐'}</strong><span>현재 {guidance.current_score}점 · 후보 기준 {guidance.minimum_candidate_score}점 · {guidance.score_gap}점 부족</span>{guidance.suppressed_by_policy && <span className="badge critical">정책으로 억제됨</span>}</div><h4>성립한 탐지 조건</h4>{guidance.conditions.length ? <div className="guidance-grid">{guidance.conditions.map(condition => <article key={`${condition.detector}-${condition.evidence_type}`}><strong title={condition.evidence_type}>{evidenceLabel(condition.evidence_type)}</strong><small title={condition.detector}>{detectorLabel(condition.detector)}</small><span>기본 +{condition.contribution} · 적용 +{condition.weighted_contribution}</span><p>{condition.description}</p><div className="evidence-metrics">{Object.entries(condition.metrics).map(([key, value]) => <span key={key} title={key}><b>{metricLabel(key)}</b><span className="metric-output"><MetricValue name={key} value={value}/></span></span>)}</div></article>)}</div> : <p className="muted">현재 설정에서는 이 외부 IP에 대한 탐지 근거가 생성되지 않았습니다. 생성된 페이로드 서명 또는 탐지 조건 완화를 검토해야 합니다.</p>}<h4>점수 조정 내역</h4>{guidance.adjustments.length ? <ul className="adjustments">{guidance.adjustments.map((adjustment, index) => <li key={`${adjustment.kind}-${index}`}><strong className={adjustment.points < 0 ? 'critical' : 'low'}>{adjustment.points > 0 ? '+' : ''}{adjustment.points}</strong><span>{adjustmentLabel(adjustment.kind)} · {adjustment.explanation}</span></li>)}</ul> : <p className="muted">적용된 감점이나 추가 조정이 없습니다.</p>}<h4>권장 변경</h4>{guidance.recommendations.length ? <div className="guidance-recommendations">{guidance.recommendations.map((recommendation, index) => <article key={recommendation.id ?? `${recommendation.kind}-${recommendation.detector ?? index}`}><div className="header-actions"><strong>{recommendation.detector ? detectorLabel(recommendation.detector) : '탐지 정책 검토'}</strong><span className={`badge ${recommendation.risk === 'HIGH' ? 'critical' : 'medium'}`}>오탐 위험 {recommendation.risk}</span></div><p>{recommendation.rationale}</p><small>예상 {recommendation.projected_score}점 · +{recommendation.score_gain}점</small><small>{recommendation.risk_note}</small></article>)}</div> : <p className="muted">현재 설정에서 추가 점수 조정이 필요하지 않습니다.</p>}{guidance.warnings.map(warning => <p className="guidance-warning" key={warning}>주의: {warning}</p>)}<div className="guidance-actions"><RoleControl minimum="ANALYST"><button type="button" disabled={reanalyzing || !guidance.recommendations.some(item => item.kind === 'DETECTOR_WEIGHT' || item.kind === 'MINIMUM_SCORE')} onClick={onReanalyze}>{reanalyzing ? '재분석 생성 중…' : '추천 설정으로 재분석'}</button></RoleControl>{reanalysisError && <p role="alert" className="error-text">{reanalysisError.message}</p>}</div></>}</section>;
}

function PayloadSignatures() {
  const pagination = usePolicyPage<PayloadSignature>('payload-signatures');
  const { query, rows } = pagination;
  return <><header><p className="eyebrow">ANALYST-GUIDED DETECTION</p><h1>Payload signatures</h1><p className="muted">Manage versioned signatures created from confirmed C2 flows. Disabled signatures retain their provenance but are excluded from future analysis snapshots.</p></header><PolicyPagination {...pagination}/><AsyncState query={query} empty={data => items(data).length === 0}>{() => <div className="table-wrap policy-records"><table aria-label="Payload signatures"><thead><tr><th>Signature</th><th>Status</th><th>Guards</th><th>Match features</th><th>Thresholds</th><th>Provenance</th><th>Manage</th></tr></thead><tbody>{rows.map(signature => <PayloadSignatureRow key={signature.id} signature={signature} />)}</tbody></table></div>}</AsyncState></>;
}

function PayloadSignatureRow({ signature }: { signature: PayloadSignature }) {
  const client = useQueryClient();
  const [editing, setEditing] = useState(false);
  const update = useMutation<PayloadSignature, Error, Partial<PayloadSignature>>({
    mutationFn: changes => api.patch(`/payload-signatures/${signature.id}`, changes),
    onSuccess: () => {
      setEditing(false);
      client.invalidateQueries({ queryKey: ['payload-signatures'] });
    },
  });
  const deletion = usePolicyDeletion();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    update.mutate({
      name: String(form.get('name')),
      description: String(form.get('description') ?? ''),
      length_tolerance_ratio: Number(form.get('length_tolerance_ratio')),
      entropy_tolerance: Number(form.get('entropy_tolerance')),
      simhash_max_distance: Number(form.get('simhash_max_distance')),
    });
  };
  return <Fragment>
    <tr>
      <td data-label="Signature"><strong>{signature.name}</strong><code>{signature.id}</code><small>{signature.description || 'No description'}</small><small>Version {signature.version}</small></td>
      <td data-label="Status"><span className={`badge ${signature.enabled ? 'online' : 'offline'}`}>{signature.enabled ? 'ENABLED' : 'DISABLED'}</span></td>
      <td data-label="Guards">{signature.protocol ?? 'Any protocol'}<small>{signature.direction ?? 'Any direction'} · port {signature.service_port ?? 'any'}</small></td>
      <td data-label="Match features">Exact SHA-256<small>{signature.payload_prefix_hash || signature.payload_simhash ? 'Structural comparison available' : 'Exact only'}</small><small className="hash-value">{signature.payload_hash ?? 'Not reported'}</small><small>Prefix hash</small><code>{signature.payload_prefix_hash ?? 'Not reported'}</code><small>SimHash</small><code>{signature.payload_simhash ?? 'Not reported'}</code></td>
      <td data-label="Thresholds">Length ±{Math.round(signature.length_tolerance_ratio * 100)}%<small>Entropy ±{signature.entropy_tolerance} · SimHash ≤ {signature.simhash_max_distance}</small></td>
      <td data-label="Provenance"><Link to={`/analyses/${signature.source_job_id}`}>Source analysis {signature.source_job_id}</Link><small>Label</small><code>{signature.source_label_id}</code><small>Flow {signature.source_flow_id}</small><small>Registered {fmt(signature.created_at)} · {signature.created_by ?? 'Not reported'}</small><small>Changed {fmt(signature.updated_at)}</small></td>
      <td data-label="Manage"><div className="row-actions"><RoleControl minimum="ANALYST"><button type="button" className={signature.enabled ? 'danger' : ''} disabled={update.isPending} aria-label={`${signature.enabled ? 'Disable' : 'Enable'} ${signature.name}`} onClick={() => update.mutate({ enabled: !signature.enabled })}>{signature.enabled ? 'Disable' : 'Enable'}</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="secondary" aria-label={`Edit ${signature.name}`} onClick={() => { update.reset(); setEditing(true); }}>Edit</button></RoleControl><RoleControl minimum="ANALYST"><button type="button" className="danger" aria-label={`Delete ${signature.name}`} onClick={() => deletion.ask({ resource: 'payload-signatures', id: signature.id, name: signature.name })}>Delete</button></RoleControl></div>{update.error && !editing && <p role="alert" className="error-text">{update.error.message}</p>}</td>
    </tr>
    {editing && <tr className="expanded-row"><td colSpan={7}><RoleControl minimum="ANALYST"><form className="flow-review-form" onSubmit={submit}><h3>Edit payload signature</h3><div className="grid"><label>Name<input name="name" defaultValue={signature.name} maxLength={200} required /></label><label>Description<textarea name="description" defaultValue={signature.description} maxLength={2000} rows={3} /></label><label>Length tolerance ratio<input name="length_tolerance_ratio" type="number" min="0" max="1" step="0.01" defaultValue={signature.length_tolerance_ratio} required /></label><label>Entropy tolerance<input name="entropy_tolerance" type="number" min="0" max="4" step="0.01" defaultValue={signature.entropy_tolerance} required /></label><label>SimHash maximum distance<input name="simhash_max_distance" type="number" min="0" max="32" defaultValue={signature.simhash_max_distance} required /></label></div><p className="muted">Saving creates the next signature version. Existing completed analyses keep their original snapshot.</p>{update.error && <p role="alert" className="error-text">{update.error.message}</p>}<div className="actions"><button disabled={update.isPending}>{update.isPending ? 'Saving…' : 'Save signature'}</button><button type="button" className="secondary" onClick={() => setEditing(false)}>Cancel</button></div></form></RoleControl></td></tr>}
  </Fragment>;
}

function IntegrationSettingsPage() {
  const q = useQuery<IntegrationSettings, Error>({ queryKey: ['integration-settings'], queryFn: () => api.get('/integration-settings') });
  const [draft, setDraft] = useState<IntegrationSettings | null>(null);

  const save = useMutation({
    mutationFn: (value: IntegrationSettings) => {
      const version = value.version;
      const settings: Partial<IntegrationSettings> = { ...value };
      delete settings.version;
      delete settings.updated_by;
      delete settings.updated_at;
      return api.put<IntegrationSettings>('/integration-settings', { ...settings, expected_version: version });
    },
    onSuccess: () => { setDraft(null); void q.refetch(); },
  });
  return <><header><p className="eyebrow">ADMINISTRATION</p><h1>Threat intelligence & MISP</h1><p className="muted">API key는 배포 환경에서만 관리합니다. 이 화면은 공개 운영 정책과 두 MISP Event만 저장합니다.</p></header><AsyncState query={q}>{data => <>
    <section className="panel policy-settings" aria-label="Current integration policy">
      <h2>Current policy · version {data.version}</h2>
      <p>Changed {fmt(data.updated_at)} · {data.updated_by ?? 'Not reported'}</p>
      {!data.misp_verify_tls && <p className="error-text">TLS verification is disabled. MISP server identity is not verified.</p>}
      <p>Automatic registration can write candidate IPs to MISP Events and automatically confirm C2. Review automation policy before enabling it.</p>
      {!draft && <button type="button" onClick={() => { save.reset(); setDraft(data); }}>Edit integration settings</button>}
      <dl>{([
        ['VirusTotal', data.virustotal_enabled], ['AbuseIPDB', data.abuseipdb_enabled], ['MISP', data.misp_enabled],
        ['MISP URL', data.misp_url], ['MISP TLS verification', data.misp_verify_tls],
        ['TI timeout (seconds)', data.threat_intel_timeout_seconds], ['TI request interval (seconds)', data.threat_intel_request_delay_seconds],
        ['AbuseIPDB max age (days)', data.abuseipdb_max_age_days], ['AbuseIPDB positive threshold', data.abuseipdb_positive_threshold],
        ['Candidate automatic enrichment', data.candidate_auto_enrichment_enabled], ['Enrichment limit', data.candidate_auto_enrichment_limit],
        ['Enrichment workers', data.candidate_auto_enrichment_workers], ['Enrichment queue capacity', data.candidate_auto_enrichment_queue_capacity],
        ['Management Event ID', data.management_event_id], ['Management automatic registration', data.management_auto_register],
        ['Immediate action Event ID', data.immediate_action_event_id], ['Immediate action automatic registration', data.immediate_action_auto_register],
        ['Minimum positive providers', data.immediate_action_min_positive_providers],
      ] as const).map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{typeof value === 'boolean' ? value ? 'Enabled' : 'Disabled' : value === undefined || value === '' ? 'Not reported' : value}</dd></div>)}</dl>

    </section>
    {save.isSuccess && !draft && <p role="status">설정이 저장되었습니다.</p>}
    {draft ? <form className="panel form" aria-label="외부 TI 및 MISP 설정" onSubmit={event => { event.preventDefault(); save.mutate(draft); }}><fieldset><legend>공급자 정책</legend><label className="check"><input type="checkbox" checked={draft.virustotal_enabled} onChange={event => setDraft({ ...draft, virustotal_enabled: event.target.checked })} />VirusTotal 사용</label><label className="check"><input type="checkbox" checked={draft.abuseipdb_enabled} onChange={event => setDraft({ ...draft, abuseipdb_enabled: event.target.checked })} />AbuseIPDB 사용</label><label>AbuseIPDB 양성 기준<input type="number" min="0" max="100" value={draft.abuseipdb_positive_threshold} onChange={event => setDraft({ ...draft, abuseipdb_positive_threshold: Number(event.target.value) })} /></label><label className="check"><input type="checkbox" checked={draft.misp_enabled} onChange={event => setDraft({ ...draft, misp_enabled: event.target.checked })} />MISP 사용</label><label>MISP URL<input value={draft.misp_url} onChange={event => setDraft({ ...draft, misp_url: event.target.value })} /></label><label className="check"><input type="checkbox" checked={draft.misp_verify_tls} onChange={event => setDraft({ ...draft, misp_verify_tls: event.target.checked })} />MISP TLS 인증서 검증</label><label>외부 TI 요청 간격(초)<input type="number" min="0" max="60" step="0.1" value={draft.threat_intel_request_delay_seconds} onChange={event => setDraft({ ...draft, threat_intel_request_delay_seconds: Number(event.target.value) })} /><small>TI와 MISP 요청은 한 번에 하나씩 실행되며, 완료 후 이 간격만큼 대기합니다.</small></label></fieldset><fieldset><legend>Candidate 자동화</legend><label>관리 Event ID<input value={draft.management_event_id} onChange={event => setDraft({ ...draft, management_event_id: event.target.value })} /></label><label className="check"><input type="checkbox" checked={draft.management_auto_register} onChange={event => setDraft({ ...draft, management_auto_register: event.target.checked })} />Candidate 생성 시 관리 Event 자동 등록</label><label>즉시조치 Event ID<input value={draft.immediate_action_event_id} onChange={event => setDraft({ ...draft, immediate_action_event_id: event.target.value })} /></label><label>즉시조치 최소 양성 공급자<input type="number" min="2" max="3" value={draft.immediate_action_min_positive_providers} onChange={event => setDraft({ ...draft, immediate_action_min_positive_providers: Number(event.target.value) })} /></label><label className="check"><input type="checkbox" checked={draft.immediate_action_auto_register} onChange={event => setDraft({ ...draft, immediate_action_auto_register: event.target.checked })} />자동 CONFIRMED_C2 및 즉시조치 Event 등록</label></fieldset><p>Disabling TLS verification removes server identity checks. Automatic CONFIRMED_C2 and Event registration can change operational records.</p><button type="button" className="secondary" disabled={save.isPending} onClick={() => setDraft(null)}>Cancel editing</button><button disabled={save.isPending}>{save.isPending ? '저장 중…' : '설정 저장'}</button>{save.isSuccess && <p role="status">설정이 저장되었습니다.</p>}{save.error && <p role="alert" className="error-text">{save.error.message}</p>}</form> : null}</>}</AsyncState></>;
}

function Allowlist() {
  const client = useQueryClient();
  const [creating, setCreating] = useState(false);
  const pagination = usePolicyPage<AllowEntry>('allowlist');
  const [validationError, setValidationError] = useState<string>();
  const { query: q, rows } = pagination;
  const add = useMutation({ mutationFn: (body: unknown) => api.post('/allowlist', body), onSuccess: () => client.invalidateQueries({ queryKey: ['allowlist'] }) });
  const deletion = usePolicyDeletion();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const body: Record<string, FormDataEntryValue | boolean> = Object.fromEntries(new FormData(form).entries());
    setValidationError(undefined);
    if (body.expires_at) {
      const localExpiration = String(body.expires_at);
      const expiration = new Date(localExpiration);
      if (Number.isNaN(expiration.getTime()) || localDateTimeValue(expiration) !== localExpiration) {
        setValidationError('Expiration is not a valid local date and time');
        return;
      }
      if (expiration <= new Date()) {
        setValidationError('Expiration must be in the future');
        return;
      }
      body.expires_at = expiration.toISOString();
    } else delete body.expires_at;
    body.enabled = true;
    add.mutate(body, { onSuccess: () => form.reset() });
  };
  return <>
    <header><p className="eyebrow">FALSE-POSITIVE CONTROL</p><h1>Exceptions and infrastructure policies</h1></header>
    <section className="panel compact">
      <p><strong>IP, CIDR, domain, and fingerprint entries fully suppress matching candidates.</strong></p>
      <p className="muted">Trusted DNS/NTP policies reduce score only when the registered IP also matches UDP/53 or UDP/123. Protocol or port alone never suppresses a candidate.</p>
    </section>
    <RoleControl minimum="ANALYST"><button type="button" onClick={() => setCreating(true)}>Create entry</button></RoleControl>
    {creating && <RoleControl minimum="ANALYST"><form className="panel form-inline" onSubmit={submit}>
      <label>Type<select name="type"><option value="IP">IP — fully suppress</option><option value="CIDR">CIDR — fully suppress</option><option value="DOMAIN_SUFFIX">Domain suffix — fully suppress</option><option value="TLS_FINGERPRINT">TLS fingerprint — fully suppress</option><option value="CERT_FINGERPRINT">Certificate fingerprint — fully suppress</option><option value="TRUSTED_DNS">Trusted DNS — UDP/53 score adjustment</option><option value="TRUSTED_NTP">Trusted NTP — UDP/123 score adjustment</option></select></label>
      <label>Value<input name="value" required /></label>
      <label>Description<input name="description" required /></label>
      <label>Expires at<input name="expires_at" type="datetime-local" min={nextLocalMinuteValue(new Date())} /></label>
      <RoleControl minimum="ANALYST"><button disabled={add.isPending}>{add.isPending ? 'Adding…' : 'Add entry'}</button></RoleControl>
      {validationError && <p role="alert" className="error-text">{validationError}</p>}
      {add.error && <p role="alert" className="error-text">{add.error.message}</p>}
      <button type="button" className="secondary" onClick={() => setCreating(false)}>Cancel creation</button>
    </form></RoleControl>}
    <PolicyPagination {...pagination}/>
    <AsyncState query={q}>{() => rows.length ? <ul className="entries policy-records">{rows.map(entry => <li key={entry.id}><code>{entry.type}</code><strong>{entry.value}</strong><code>{entry.id}</code><small>{entry.enabled === undefined ? 'Status not reported' : entry.enabled ? 'ENABLED' : 'DISABLED'}</small><small>Registered {fmt(entry.created_at)}</small><small>Changed {fmt(entry.updated_at)}</small><span>{entry.description}</span>{entry.expires_at && <small>Expires {fmt(entry.expires_at)}</small>}<RoleControl minimum="ANALYST"><button className="danger" aria-label={`Delete ${entry.value}`} onClick={() => deletion.ask({ resource: 'allowlist', id: entry.id, name: entry.value })}>Delete</button></RoleControl></li>)}</ul> : <div className="state">No allowlist entries</div>}</AsyncState>
  </>;
}

export default function App() {
  const location = useLocation();
  const [authentication, setCurrentAuthentication] = useState(captureAuthentication);
  const queryClient = useQueryClient();
  const authenticated = hasAuthentication(authentication);
  useLayoutEffect(() => {
    const transition = () => { queryClient.clear(); setCurrentAuthentication(captureAuthentication()); };
    window.addEventListener('c2hunter-auth-changed', transition);
    window.addEventListener('c2hunter-auth-invalid', transition);
    return () => { window.removeEventListener('c2hunter-auth-changed', transition); window.removeEventListener('c2hunter-auth-invalid', transition); };
  }, [queryClient]);
  if (accountState().status === 'loading' && location.pathname !== '/login') return <main className="login"><p role="status">보안 세션 확인 중… / Checking secure session…</p></main>;
  return <Routes><Route path="/login" element={<AccountLogin/>}/><Route path="*" element={!authenticated ? <Navigate to="/login" replace/> : <Shell key={authentication.epoch}>{authentication.user?.must_change_password ? <AccountHome/> : <Routes><Route path="/account" element={<AccountHome/>}/><Route path="/account/activity" element={authentication.authKind === 'session' ? <AccountAudit own/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="/admin/users" element={authentication.authKind === 'session' && hasRole('ADMIN') ? <AccountUsers/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="/admin/audit" element={authentication.authKind === 'session' && hasRole('ADMIN') ? <AccountAudit/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="/" element={<Dashboard/>}/><Route path="/sensors" element={<Sensors/>}/><Route path="/sensors/:id" element={<SensorDetail/>}/><Route path="/sensor-pcaps" element={<SensorPCAPs/>}/><Route path="/external-sensors" element={<ExternalSensors/>}/><Route path="/external-sensors/enroll" element={hasRole('ADMIN') ? <EnrollSensor/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="/analyses" element={<AnalysisHistory/>}/><Route path="/analyses/new" element={hasRole('ANALYST') ? <NewAnalysis/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="/analyses/upload" element={hasRole('ANALYST') ? <PcapUpload/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="/analyses/:id" element={<JobDetail/>}/><Route path="/candidates" element={<Candidates/>}/><Route path="/candidates/:id" element={<CandidateDetail/>}/><Route path="/payload-signatures" element={<PayloadSignatures/>}/><Route path="/allowlist" element={<Allowlist/>}/><Route path="/settings/integrations" element={hasRole('ADMIN') ? <IntegrationSettingsPage/> : <div role="alert">INSUFFICIENT_ROLE</div>}/><Route path="*" element={<div className="state"><h1>Page not found</h1><Link to="/">Return to dashboard</Link></div>}/></Routes>}</Shell>}/></Routes>;
}
