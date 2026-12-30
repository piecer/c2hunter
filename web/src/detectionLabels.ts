import { formatValue, humanize } from './viewFormatting';
import type { ReportLanguage } from './reportLanguageContext';
import { singleHostEvidenceWarningLabels } from './singleHostEvidenceWarningLabels';

export const detectorDefinitions = [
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
  match_weight: '서명 일치 가중치', signature_service_port: '등록 서비스 포트', similarity_basis: '구조 유사 근거',
  similarity_basis_counts: '근거별 구조 유사 흐름 수',
  scan_suppressed_connections: '스캔 억제 연결 수',
  event_size_coefficient_of_variation: '이벤트 크기 변동계수',
  event_payload_coefficient_of_variation: '이벤트 페이로드 변동계수',
  action: '처리 방식', affected_hosts: '영향 호스트', analyst_confirmed: '분석가 확인', anomaly_score: '이상 점수', attack_target: '공격 대상', autocorrelation: '자기상관', available_feature_count: '사용 가능 특성 수', average_packets: '평균 패킷 수', baseline_population: '기준 모집단', cdn_cloud: 'CDN·클라우드 여부', coefficient_of_variation: '변동계수', command_size: '명령 크기', comparable_features: '비교 가능 특성', comparisons: '비교 결과', connections: '연결 수', connections_per_host: '호스트당 연결 수', destination_stability: '목적지 안정성', directional_feature_count: '방향별 특성 수', directional_z_score: '방향별 Z 점수', directional_z_scores: '방향별 Z 점수 목록', distinct_domains: '고유 도메인 수', distinct_hosts: '고유 호스트 수', distinct_sensors: '고유 센서 수', domain_diversity: '도메인 다양성', domain_diversity_ratio: '도메인 다양성 비율', dominant_feature_ratio: '주요 특성 비율', dominant_port: '주요 포트', dominant_port_ratio: '주요 포트 비율', duration_seconds: '지속 시간(초)', entropy_difference: '엔트로피 차이', entropy_tolerance: '엔트로피 허용치', event_count: '이벤트 수', feature: '특성', feature_vector: '특성 벡터', feature_z_floor: '특성 Z 점수 하한', fingerprint_ratio: '지문 일치 비율', fingerprint_stability: '지문 안정성', flow_payload_hashes: '흐름 페이로드 해시', increase_ratio: '증가 비율', independent_hosts: '독립 호스트 수', interval_cv: '통신 간격 변동계수', jitter_ratio: '지터 비율', length_difference: '길이 차이', length_tolerance: '길이 허용치', match_mode: '일치 방식', matched_flow_count: '일치 흐름 수', matched_payload_hash: '일치 페이로드 해시', matched_payload_position: '일치 페이로드 위치', matching_hosts: '일치 호스트 수', minimum_feature_population: '최소 특성 모집단', non_well_known_ratio: '비표준 포트 비율', observation_count: '관측 수', observed_flow_count: '관측 흐름 수', observed_spread: '관측 분산', payload_hash: '페이로드 해시', payload_stability: '페이로드 안정성', period_seconds: '주기(초)', population_size: '모집단 크기', port_stability: '포트 안정성', prefix_match: '접두부 일치', public_dns_ntp: '공용 DNS·NTP 여부', rarity: '희소도', raw_z_scores: '원시 Z 점수', repetition_count: '반복 횟수', sample_count: '표본 수', service_port: '서비스 포트', service_ports: '서비스 포트 목록', signature_id: '서명 ID', signature_name: '서명 이름', signature_version: '서명 버전', simhash_distance: 'SimHash 거리', simhash_max_distance: 'SimHash 최대 거리', size_coefficient_of_variation: '크기 변동계수', size_cv: '크기 변동계수', size_similarity: '크기 유사도', synchronized_hosts: '동기화 호스트 수', target_port: '대상 포트', target_protocol: '대상 프로토콜', timestamp_tolerance_seconds: '시각 허용 범위(초)', top_contributing_features: '주요 기여 특성', well_known_port_max: '표준 포트 상한', window_seconds: '관측 구간(초)', z_threshold: 'Z 점수 임계값',
};

const adjustmentLabels: Record<string, string> = { SINGLE_HOST_HUNTING_MODE: '단일 호스트 탐지 모드', SINGLE_HOST: '단일 호스트 감점', LOW_SAMPLE: '표본 부족 감점', PUBLIC_DNS_NTP: '공용 DNS·NTP 감점', CDN_CLOUD: 'CDN·클라우드 감점', HIGH_VOLUME: '대용량 통신 감점', HIGH_VOLUME_TCP_SESSION: '대용량 TCP 세션 감점' };

export const evidenceLabel = (type?: string) => type ? evidenceLabels[type] ?? '사용자 정의 탐지 근거' : '탐지 근거';

export const detectorLabel = (name?: string) => name ? detectorLabels[name] ?? '사용자 정의 탐지기' : '알 수 없는 탐지기';

export const metricLabel = (name: string) => metricLabels[name] ?? humanize(name);

export const evidenceWarningLabel = (warning: string) => Object.hasOwn(singleHostEvidenceWarningLabels, warning) ? singleHostEvidenceWarningLabels[warning].join(' / ') : warning;

export const adjustmentLabel = (kind: unknown, language: ReportLanguage = 'ko') => {
  if (typeof kind !== 'string' || !kind.trim()) return language === 'ko' ? '점수 조정' : 'Score adjustment';
  if (language === 'en') return kind === 'CDN_CLOUD' ? 'CDN / Cloud' : humanize(kind.toLowerCase());
  if (kind.startsWith('DETECTOR_WEIGHT_')) return `${evidenceLabel(kind.replace('DETECTOR_WEIGHT_', ''))} 가중치`;
  return Object.hasOwn(adjustmentLabels, kind) ? adjustmentLabels[kind] : '점수 조정';
};

export const localizedMetricValue = (value: unknown) => {
  const labels: Record<string, string> = { EXACT: '정확 일치', PAYLOAD_ONLY: '페이로드만 일치', STRUCTURAL: '구조 유사', FIRST: '첫 페이로드', LAST: '마지막 페이로드', NO_COMPLETION_OBSERVED: '세션 성립 미관찰', REFUSED_OR_RESET_OBSERVED: 'RST 응답 관찰', PEER_RESPONSE_OBSERVED: 'Peer 응답 관찰', LOCAL_ACK_OBSERVED: 'Local ACK 관찰', ESTABLISHED_OBSERVED: '세션 성립 관찰', SYN_TRANSMISSION_OBSERVATIONS: 'SYN 전송 관측', observation_budget_exceeded: '관측 예산 초과', episode_budget_exceeded: '에피소드 예산 초과', candidate_evidence_budget_exceeded: '후보 evidence 예산 초과', analysis_evidence_budget_exceeded: '분석 evidence 예산 초과', alert: '경고', monitor: '관찰', HIGH: '높음', LOW: '낮음' };
  return typeof value === 'string' && labels[value] ? labels[value] : formatValue(value);
};
