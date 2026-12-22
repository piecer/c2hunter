# C2Hunter 데이터 모델

이 문서는 논리 설계와 현재 물리 저장 구조를 함께 설명한다. 아래 논리 엔터티 표는
동일 이름의 SQL table이나 모든 필드/보관 자동화가 구현되었다는 뜻이 아니다.
현재 PostgreSQL은 `controller_objects`, `candidate_records`, job snapshot table과
개별 lifecycle/auth table을 사용한다. ClickHouse의 실제 table은 3절 첫머리에 구분한다.

## 1. 모델링 원칙

- 모든 시각은 UTC `timestamptz`/고정밀 timestamp로 저장하고 원 센서 시각과 보정 offset을 함께 보존한다.
- 외부 API ID는 UUID/ULID, Sensor ID는 사용자가 제공하는 전역 고유 문자열을 사용한다.
- IP/CIDR 값은 입력 경계에서 검증·정규화한다. 현재 Flow JSON의 IP는 문자열이며,
  모든 주소를 PostgreSQL `inet`/ClickHouse native IP column으로 저장하지는 않는다.
- 분석 재현성을 위해 job의 센서 선택, 내부 CIDR, detector 버전, threshold, allowlist를 snapshot으로 고정한다.
- Flow 대용량 행은 ClickHouse, 관계·상태·권한·감사는 PostgreSQL, binary는 MinIO에 둔다.
- soft reference인 PCAP은 만료될 수 있으며 결과에는 `AVAILABLE/EXPIRED/DELETED/FAILED`를 명시한다.

## 2. PostgreSQL 제어 모델

### 2.1 Identity/RBAC

| 엔터티 | 핵심 필드/제약 |
|---|---|
| `auth_users` (물리 table) | `id`, unique `username`, `password_hash`, 단일 `role`, `active`, generation/timestamps; 로컬 비밀번호 계정, OIDC 미구현 |
| 사람 역할 | enum `ADMIN, ANALYST, VIEWER`; sensor credential은 별도이며 `SENSOR` 역할이나 `user_roles` table은 사용하지 않음 |
| `sensor_credentials` (논리 레코드) | `sensor_id`, `token_hash`, `created_at`, `rotated_at`, `revoked_at`; agent token 원문/개인키 저장 금지. 인증서 serial/fingerprint 또는 agent-token expiry 필드는 없음(ADR-0003) |

논리 모델로 표시한 엔터티는 독립 SQL table의 존재를 의미하지 않는다. 현재 Sensor credential은
repository의 `sensor_credential` 객체로 저장된다. 일회성 enrollment의 `expires_at`과 agent token의
회전/폐기는 서로 다른 수명주기다. 현재 named-account 물리 스키마와 세션/감사 계약은
`auth_schema.py`, `authentication.md`를 따른다.

### 2.2 Sensor

| 엔터티 | 핵심 필드/제약 |
|---|---|
| `sensors` | unique `sensor_id`, name, hostname, agent/os/kernel version, capabilities JSON, enabled, reported_status, derived_status, current_time, clock_offset_ms, available_disk_bytes, drop stats, last_heartbeat_at, last_error |
| `sensor_interfaces` | id, sensor FK, name, MAC, direction enum, VLAN-direction map, BPF/rule metadata; `(sensor_id,name)` unique |
| `sensor_heartbeats` | sensor FK, observed/reported time, status, CPU/memory/disk, active jobs, rx/drop count, pending bytes, last_error; time partition/30일 보관 |
| `sensor_groups` | id, unique name, description |
| `sensor_group_members` | `(group_id,sensor_id)` unique |
| `sensor_tags` | `(sensor_id,key,value)` unique |
| `sensor_commands` | id, sensor/job FK, type, payload, status, attempt, issued/acked/completed time, error; command ID로 멱등 |

`derived_status`는 heartbeat timeout/clock skew를 반영한다. 2초 초과 clock skew는 `DEGRADED`이며 원 reported status를 덮어쓰지 않는다.

### 2.3 분석·캡처

| 엔터티 | 핵심 필드/제약 |
|---|---|
| `analysis_jobs` | id, owner, name/analyst note, 전역 unique `idempotency_key`, mode(`LIVE/HISTORICAL/REANALYSIS/PCAP_UPLOAD`), source type/upload metadata, current_status, capture/analysis parameter snapshot JSON, dataset FK, created/updated/started/completed time, cancellation, partial/failure summary |
| `analysis_job_sensors` | `(job_id,sensor_id)` unique, source group, command/status, packet/byte/flow counts, loss count, capture/upload/ingest times, failure code/detail |
| `job_state_transitions` | id, job FK, from/to status, occurred_at, actor type/id, reason/error code; append-only |
| `capture_datasets` | id, start/end, immutable flag, selected sensors, completeness, flow watermark, pcap availability |
| `analysis_runs` | id, job/dataset FK, profile and detector-version snapshot, internal networks, allowlist snapshot timestamp/hash, started/completed time, warning JSON |
| `ingest_batches` (논리 모델) | 구형 배치의 중복 확인은 ClickHouse `flow_batch_ledger`를 사용한다. 협상된 LIVE 배치는 작업 저장소에서 아래의 스트림별 검증 상태를 관리한다. |
| `job_flow_record_chunks` (현재 PostgreSQL) | `(job_id,chunk_no)`별 normalized flow-record 배열 JSONB. 순서대로 읽어 job snapshot을 구성하며 compact metadata와 분리 |
| `job_flow_records` (legacy) | job ID별 단일 JSONB payload; 명시적 migration이 chunk table로 옮기고 이전 행을 제거하며 읽기 fallback만 유지 |
| `job_payload_signatures` | job ID PK, 해당 run에 고정한 활성 Payload signature snapshot JSONB. compact metadata와 분리하며 분석·명시적 evidence 작업에서 로드 |

`flow-batch-custody-v1`의 전달 증빙은 PostgreSQL `controller_objects` 또는 SQLite `objects`의
`capture-delivery-v1/<job_id>` 종류에 저장한다. Memory에서는 같은 정보를 작업별로 분리한다.
센서 할당, 인터페이스·부팅·스트림, 종료 선언, 순번별 `RESERVED`/`VERIFIED` 상태와 원문 및
정규화 해시를 보관한다. 이 증빙에 배치 본문을 복제하지 않는다. 분석용으로 확정한 행과
`capture_delivery`는 작업의 `dataset_id`에 묶인다. 이후 검증된 지연 배치는 원본을 변경하지 않는다.
센서 시각에 마이크로초 미만의 값이 있으면 `flow-records-projection-ns-v1`으로 나노초 잔여분을
보존한다. 기존 `flow-records-projection-v1` 해시는 바꾸지 않는다. ClickHouse의 마이크로초 색인은
시간창 후보를 찾는 데 쓰며, 최종 경계는 저장된 시각을 기준으로 판정한다.
재분석과 트래픽 선택에서도 이 정밀도를 보존한다. `flow_id`는 마이크로초 단위 행의 기존 키를
유지하며 그보다 정밀한 행은 같은 순간의 다른 표기를 통합하고 서로 다른 나노초를 구별한다.

LIVE 한도 도달 보고는 센서가 적은 `reported_at` 대신 Controller가 받은 가장 늦은 시각을
`capture_completion_received_at`에 저장한다. 모든 참여 센서가 보고하면 이 시각과 원래 종료 시각
(`capture.requested_end_time`) 중 이른 값을 `end_time`과 `capture_stopped_at`에 기록한다.
패킷 한도로 잘린 집계는 보존한 패킷에 귀속할 수 없는 표본과 도메인·TLS·ICMP 증거를 제거한다.
`tcp_flags_observed=false`일 때 TCP 카운터 0은 관측값이 아니다. 협상된 센서와 구형 센서가 섞인
한도 적용 작업은 범위에 맞는 구형 센서의 제한 전 패킷 수를 `capture_delivery.legacy_observed_packets`에
보존한다. 갱신 시 이미 버려진 구형 패킷만 손실에 더하고, 다시 읽은 검증 배치와 중복 계산하지 않는다.

LIVE·재분석 작업의 비공개 `processing.phase`가 `ANALYSIS_ENQUEUE_PENDING`이면 전송 확인 대기 중이다.
복구 주기마다 최대 8개의 작업을 순환 조회하고, 확인 시 같은 작업·시도의 대기 상태만 갱신한다.

#### C2 관측 정보 (`c2-observation-v1`)

Flow의 선택 필드 `c2_observation`은 최대 4,000 ASCII 바이트의 공백 없는 JSON **문자열**이다.
필드가 없으면 미관측이며 명시적 null은 허용하지 않는다. 보관된 원문과 저장용 투영 모두에
포함한다. 기존 데이터셋에 기본값을 쓰지 않는다. 필드 순서와 의미는 다음과 같다.

1. `v`: 정수 1. `kind`: PCAP의 단일 `PACKET` 또는 센서의 방향별 `AGGREGATE`.
2. `state`: 표본을 모두 보존한 `COMPLETE`, 앞부분만 보존한 `SAMPLED`, 근거가 부족한
   `UNSUPPORTED`, 추가 관측 한도를 나타내는 `LIMIT`. 마지막 두 상태의 `payload_packets`는
   null이고 `bursts`는 빈 배열이다. 관측된 0은 `COMPLETE`이고 `parser=NONE`이다.
3. `payload_packets`: 데이터가 실린 TCP/UDP 패킷 수. 재전송도 포함한다. `bursts`는 최대
   128개의 `[시작µs,끝µs,패킷 수,payload 바이트]`다. 기준은 해당 행의 시작 시각이며,
   상대 시각을 µs로 내린 뒤 연속한 payload 간격이 50,000µs 이하면 하나로 묶는다.
   원 시각의 역전 또는 표본 한도에 도달하면 표본 추가를 중단한다. 보존량은 세 번째 값의
   합이고, 전체 수와의 차이가 누락 패킷 수다. `PACKET`의 시작·끝 오프셋은 모두 0이다.
4. `parser`: 첫 payload에서 제한된 헤더를 읽은 `HEADER`, 짧거나 형식이 맞지 않거나
   검사 한도를 넘은 `INCOMPLETE`, 해석하지 않는 `UNSUPPORTED`, payload가 없는 `NONE`.
   `meta`는 `HEADER` 이외에는 빈 배열이다. `HEADER`의 `[역할,코드,부가값]`은 아래와 같다.

| 역할 | 포트(양 끝 중 하나) | 코드 | 부가값 |
|---|---|---|---|
| `DNS_QUERY` / `DNS_RESPONSE` | UDP 53 | 단일 IN 질문의 QTYPE 1–65535 | 질의 0, 응답 RCODE 0–15 |
| `HTTP_REQUEST` | TCP 80/8000/8080 | GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH 순으로 1–7 | 0 |
| `HTTP_RESPONSE` | TCP 80/8000/8080 | HTTP/1.x 상태 100–599 | 0 |
| `TLS_CLIENT_HELLO` / `TLS_SERVER_HELLO` | TCP 443/8443 | TLS 레코드의 minor 0–4 (협상 버전 아님) | 0 |

정수는 0 이상 2⁵³−1 이하이며 소수·지수·불리언은 허용하지 않는다. 행별 JSON 증가량은
필드명과 이스케이프를 포함해 4 KiB 이내다. 존재하는 문자열 길이에 64를 더해 작업별 누적
1 MiB 및 4,096행 한도를 검사한다. 남은 예산이 부족하면 마지막 여유분으로 `LIMIT`을
표시하고 이후에는 관측 필드를 생략한다. 개별 전송 크기 제한에 걸리면 표시도 생략할 수 있다.
관측 예산이 끝나도 기존 Flow는 계속 보존한다. 패킷 수집 한도로 집계 자체가 잘린 행에는
귀속할 수 없는 관측 필드를 남기지 않고 재분석에도 해당 데이터셋의 절단 경고를 전달한다.

`analysis.module=ddos_attack` 작업은 job metadata에 bounded `ddos_attack` 상세 report와
`ddos_attack_summary` 목록 projection을 저장한다. 별도 Candidate row를 만들지 않는다. full report는
작업 상세 및 inline/PCAP 생성 응답에서 반환하고 목록 응답에서는 제외한다. 재분석은 같은 immutable
flow payload를 참조하되 새 job과 threshold snapshot을 만든다.

Job 상태 enum은 `CREATED, WAITING_FOR_SENSOR, CAPTURING, UPLOADING, INGESTING, ANALYZING, COMPLETED, PARTIALLY_COMPLETED, FAILED, CANCELLED`다. terminal 상태는 되돌리지 않는다.

이력 화면에서 수정 가능한 값은 `name`과 analyst note뿐이다. source/dataset, capture·analysis snapshot, 시간 범위, 후보와 evidence는 불변이며 탐지 조건 변경은 새 `analysis_runs`를 만드는 reanalysis로 처리한다. 사용자가 terminal job을 명시적으로 삭제하면 해당 job의 후보와 생성 export를 함께 삭제하지만 append-only 삭제 감사 이벤트는 유지한다. 보관 정책에 의한 PCAP 만료는 이 명시적 job 삭제와 달리 후보를 삭제하지 않는다.

Stage 10의 `pcap_offset_index_jobs`는 공개 job 모델이 아닌 내부 LIVE-segment 작업 ledger다. finalized/retained LIVE segment marker, canonical sensor/job/object binding, queue status, attempt, retry time, lease token/expiry, stable terminal code만 저장한다. segment JSON의 내부 `index_intent_state`는 `PENDING/DEFERRED/COMPLETED/FAILED`이고 schema/parser contract version과 함께 task 전이 transaction에서 갱신된다. `COMPLETED/FAILED`는 terminal이라 reconciliation이 다시 admit하지 않고, `PENDING/DEFERRED`만 유실된 task 복구 대상이다. READY owner와 staging generation은 canonical LIVE source 삭제/보관 시 cascade되고, 연결되지 않은 archive source는 보존된다. 이 per-segment metadata는 optional이며 export가 Stage 12 전에는 조회하지 않는다.

Stage 11 posting lifecycle도 공개 analysis/export job이 아니라 내부 derived-data ledger다. `pcap_posting_index_intents` 상태는 `PENDING/DEFERRED/COMPLETED/FAILED`, `pcap_posting_index_jobs` 상태는 `QUEUED/RUNNING/COMPLETED/FAILED`다. intent의 terminal 상태는 자동 재-admit하지 않고, task의 만료 lease는 attempt 한도 안에서 recovery/retry한다. 이 상태나 내부 marker field는 REST/OpenAPI 응답에 노출하지 않는다.

캡처 파라미터 snapshot은 시작/종료/기간/packet·byte limit, directions, BPF, src/dst CIDR와 port, protocols, IP version, payload/PCAP flags, timeout을 포함한다. 여러 종료 조건 중 먼저 충족된 이유를 `analysis_job_sensors.stop_reason`에 기록한다.

### 2.4 후보·증거

| 엔터티 | 핵심 필드/제약 |
|---|---|
| `candidates` | id, run FK, candidate IP, score(0..100), severity, first/last seen, protocols/ports, distinct host/sensor count, false-positive notes, confidence/warnings; `(run_id,candidate_ip)` unique |
| `evidence` | id, candidate FK, detector name/version, type, raw score, capped contribution, description, first/last seen, metrics JSON, confidence, false-positive note |
| `candidate_internal_hosts` | candidate FK, internal IP, first/last seen, connection/packet/byte count |
| `candidate_sensor_observations` | candidate/sensor FK, first/last seen, flow count, clock offset/warning |
| `attack_targets` | candidate FK, target IP/port/protocol, first/last seen, peak PPS, baseline PPS, increase ratio, affected host count |
| `score_adjustments` | candidate FK, type(`ALLOWLIST/PUBLIC_DNS_NTP/CDN_CLOUD/SINGLE_HOST/LOW_SAMPLE/HIGH_VOLUME/DETECTOR_WEIGHT_*`), points, rule/allowlist FK, explanation |

Evidence `metrics`에는 detector 입력값을 machine-readable 형태로 보존한다. 최종 점수만 저장해 계산 근거를 잃지 않는다.

수동 조사 결과는 `candidates`와 별개로 작업당 하나다. 메모리는 전용 사전, SQLite `objects`와
PostgreSQL `controller_objects`는 `kind=c2-manual-review-v1`, `id=job_id`를 사용한다. 최대 256 KiB의
결과 문서(승인 해시 포함), 결과 해시와 원본 결속 해시를 한 레코드에 보관한다. 원본 결속은 계보
메타데이터, 순서가 있는 흐름과 보존 후보·위치를 포함한다. 발행 직전과 조회 시 다시 검사하며
결속이 달라지면 기존 결과를 덮어쓰거나 표시하지 않는다. 원시 지표 목록이나 패킷은 복사해 저장하지
않는다. SQL에서는 작업 삭제와 같은 트랜잭션에서 지운다. 조사 문서에는 판정·전송용 후보 ID가 없다.

### 2.5 분석가 Flow 판정과 Payload signature

| 엔터티 | 핵심 필드/제약 |
|---|---|
| `flow_labels` | append-only id, job/flow ID, verdict(`C2/BENIGN`), confidence, note, 안전한 Flow/비가역 Payload 특징 snapshot, actor/time |
| `payload_signatures` | id, name/description, version, enabled, source job/flow/label, protocol/direction/service-port guard, Payload hash/prefix hash/length/entropy/printable ratio/SimHash, structural threshold, creator/timestamps |

라벨 정정은 기존 행 수정이 아니라 새 라벨 append이며 가장 최근 라벨이 현재 판정이다.
Signature 조건 변경은 version을 증가시키고 비활성화해도 provenance는 삭제하지 않는다.
동일 Payload hash에 대한 최신 `BENIGN` 라벨이 있으면 새 C2 signature 생성을 거부한다.
Payload 원문은 라벨/signature snapshot과 감사 로그에 저장하지 않는다. 다만 Sensor의
선택형 `payload_sample_hex`는 최대 256 bytes이며 job flow snapshot에 남을 수 있다.
일반 Flow 응답은 이를 제외하고 명시적 preview API가 저장 sample 또는 보존 PCAP을 사용한다.

### 2.6 Allowlist

`allowlist_entries`: id, type(`IP/CIDR/DOMAIN_SUFFIX/TLS_FINGERPRINT/CERT_FINGERPRINT/TRUSTED_DNS/TRUSTED_NTP`), normalized value, description, expires_at, enabled, creator, created/updated time. `expires_at`은 nullable이지만 지정 시 timezone을 포함한 미래 ISO 8601 시각만 허용하고 UTC로 정규화한다. IP/CIDR 명시 match는 후보 제외, 다른 공용/업무 인프라 정책은 score adjustment로 처리한다. `allowlist_suppression_stats`에 run, entry, match count, candidate IP hash/reference, timestamp를 남겨 제외 결과도 감사 가능하게 한다.

`DOMAIN_SUFFIX`의 저장값은 정규화하지 않고 유효한 요청 문자열을 그대로 보존한다. 비교할 때만
대소문자와 레이블 경계를 처리한다. `service-v1` 작업에서는 생성 당시의 정책과 시각을 사용한다.
작업 metadata의 비공개 `c2_policy_trace`는 최초 게시 시 IP별 근거 유무, 채점 결과 및 선택 여부를
보존한다. 개별 페이로드나 원시 지문은 추가 저장하지 않는다. `candidate_selection`과 선정 결과를
같이 게시하며 이후 후보 제외·삭제와 구분한다. 상한 초과 시 IP별 부분 목록은 남기지 않는다.
선정 기록의 결합값은 서로 다른 작업·정책을 섞지 않기 위한 것으로 Worker 인증이나 시도별 잠금이 아니다.

### 2.7 PCAP/object

| 엔터티 | 핵심 필드/제약 |
|---|---|
| `pcap_objects` | id, job/dataset/sensor FK, server-generated object key, start/end, size, SHA-256, packet count, rotation reason, state, retention/delete time. LIVE upload key는 `sensor-pcaps/{sensor_id}/{segment_id}/{generation}.pcap` 형태의 attempt 고유 immutable key이며 공개 filename/segment response는 그대로 유지 |
| uploaded source PCAP | `captures/{job_id}.pcap` server-generated key로 MinIO에 한 번 저장. normalized flow에는 기본적으로 raw packet hex를 중복 보관하지 않음 |
| `pcap_capture_source_versions` | canonical uploaded source별 authoritative durable identity: source/job ID, exact object key, immutable backend version ID, verified byte size/SHA-256, update time. capture upload 검증 후 PostgreSQL transaction에서 기록하며 publication/lookup은 이 row를 재검증 |
| `flow_pcap_refs` | flow identity/range와 object FK, byte/time index 힌트 |
| `pcap_offset_index_generations` | 내부 Stage 9 structural generation: build/source identity, source version/size/SHA-256, capture format, schema/parser contract versions, `STAGING/READY`, counts, index SHA-256, created time |
| `pcap_offset_index_interfaces` / `pcap_offset_index_packets` | generation-owned interface metadata와 canonical packet order의 record/data offset, captured/original/framed length, section/interface identity, raw timestamp ticks; generation 삭제 시 cascade |
| `pcap_offset_index_owners` | `(source_kind,source_id)`별 공개된 READY generation 하나를 가리키는 내부 metadata owner |
| `pcap_posting_index_intents` | `(source_kind,source_id)` PK와 `(source_kind,source_id,parent_structural_build_id)` unique; source-version row와 structural parent FK, immutable source identity/size/SHA, parent digest, structural/posting/filter contract versions, intent status/terminal attempt/error |
| `pcap_posting_index_jobs` | `(source_kind,source_id)` PK; 같은 source/parent intent composite FK, `QUEUED/RUNNING/COMPLETED/FAILED`, attempt/max attempts, next-attempt/order timestamps, opaque lease token/expiry, stable error |
| `pcap_posting_index_generations` | build ID PK; source-version FK와 structural-parent FK, `STAGING/READY`, exact source/parent/contracts binding, packet/supported/membership/dictionary/chunk/encoded-byte counts, complete dimensions, generation SHA-256, builder attempt/lease/expected prior owner |
| `pcap_posting_index_chunks` | generation FK; `(build_id,dimension,canonical_value,chunk_ordinal)` PK, first/last packet ordinal, membership count, delta-encoded ordinal bytes |
| `pcap_posting_index_owners` | `(source_kind,source_id,parent_structural_build_id)` PK와 unique build ID; composite FK로 그 exact source/parent generation의 한 READY owner만 publication |
| `pcap_exports` | 기존 sync/완료 artifact metadata: id, requester, requested job/candidate, resolved `source_job_id`, normalized filter, source manifest/count, terminal status, counters, format/filename, repository-computed immutable size/SHA-256, object key/blob, stable error, created time |
| `pcap_export_jobs` | durable lifecycle row: export/principal identity, optional principal-scoped idempotency key, request/coalesce fingerprints, requested/resolved source IDs, immutable source generation + ordered manifest JSON, canonical request/effective limits/policy version, estimated work, `QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED`, execution mode, progress phase/high-water counters/percent, cancellation request/reason, attempt/max attempts/next availability, opaque lease token/expiry, public error, artifact metadata, queued/started/updated/completed/expiry timestamps |
| `download_audits` | export/object/user, request IP, time, result, bytes |

`pcap_export_jobs`는 export ID PK, nullable key의 `(principal_scope,idempotency_key)` unique, reusable state의 principal/coalesce uniqueness, `(status,next_attempt_at,queued_at)` claim order, `(status,lease_expires_at)` recovery, parent/source-job deletion-guard index를 가진다. 이들은 durable queue correctness index이며 Stage 9 packet index가 아니다. 기존 Stage 3–7 rows/object는 backfill하지 않고 terminal `execution_mode=SYNC`로 adapt한다.

Stage 9 structural index는 **offline canonical `PCAP_UPLOAD` source 전용** derived/best-effort 내부 데이터다. builder는 retained source 전체를 읽어 size/SHA/format과 packet 구조를 검증하고, canonical job metadata와 `pcap_capture_source_versions`의 exact object key/version/size/SHA를 모두 만족하는 durable identity에 generation을 결합한다. publication/lookup PostgreSQL transaction은 mutable MinIO object를 직접 precheck하지 않고 이 authoritative row를 잠금/조회해 identity를 재검증한다. packet/interface generation 전체와 metadata owner 전환만 atomic publication하며, 실패한 staging generation은 보이지 않는다. canonical source/job 삭제는 source-version row와 해당 source의 READY/STAGING generation 소유권/rows를 같은 transaction에서 삭제하고 기존 object-cleanup outbox를 유지한다. 이 index는 public REST/OpenAPI schema를 추가하지 않고 sync/async export에서 조회되지 않으며 Stage 12 전까지 export-unused다. Stage 9는 LIVE/reanalysis indexing, postings, range reads 또는 그 밖의 Stage 10–12 동작을 포함하지 않는다.

Stage 11 posting generation은 canonical `PCAP_UPLOAD`와 eligible finalized retained `LIVE_SEGMENT` source를 다루며 반드시 READY structural generation을 parent로 가진다. 물리 dimension은 `ALL_PACKET`, `SUPPORTED`, `SRC_ADDRESS`, `DST_ADDRESS`, `SRC_PORT`, `DST_PORT`, `PROTOCOL`, `HAS_PAYLOAD`뿐이고 값에는 packet ordinal만 저장한다. offset/range/content/time/direction/service/sensor/interface는 posting schema에 없다. Generation digest는 source/parent binding document, complete dimension set, schema/parser/filter contract versions, counts, canonical dictionary와 모든 ordinal chunk를 포함한다. source manifest 순서를 따르는 내부 Analysis/Candidate facade는 이 generation들에서 bounded safe-superset ordinal view만 만들며 predicate 재검증을 대체하지 않는다.

Authoritative source-version row와 exact retained object key/backend version/size/SHA는 불변 build identity다. 특히 LIVE upload는 attempt별 immutable generation key를 사용하므로 duplicate-race loser나 과거 cleanup이 이후 같은 이름의 canonical source를 삭제할 수 없다. Canonical source/job 삭제는 posting intent/task/owner/generation/chunk를 source-bound cascade로 제거한다. Structural owner를 교체할 때는 old parent의 posting lifecycle과 child generations를 먼저 structural cascade로 제거해 서로 다른 parent의 metadata가 섞이지 않게 한다. Memory, SQLite, PostgreSQL adapter는 같은 intent/task, staging/publication, lookup/fallback, recovery, cleanup, source deletion 및 structural-replacement 계약을 구현한다.

이 다섯 posting table과 Analysis/Candidate ordinal facade는 모두 internal-only다. Stage 12는 이 ordinal을 기존 structural packet locator와 ephemeral bounded/coalesced range plan으로 변환하지만 locator/range plan을 저장하지 않는다. Public REST/OpenAPI/UI schema, response marker, offset/range read API 또는 새 persistence table/column을 추가하지 않는다. Active sparse path는 full source를 읽지 않고 immutable-version range만 읽으며 dense/unsafe plan은 sequential fallback한다.

Lifecycle row는 접수 즉시 보이지만 artifact metadata는 verified publication을 이긴 terminal compare-and-set에서만 연결한다. Active/cancelled row는 artifact field를 만들지 않는다. Terminal cleanup은 expiry age, retained terminal row count, retained artifact byte total을 각각 독립적으로 제한한다. Staging orphan cleanup은 충분히 오래되고 lifecycle row가 참조하지 않는 attempt object만 삭제한다.

Export 필터는 candidate/internal host IP, time range, port, protocol, direction, sensor와 최대 20개의 include/exclude packet-filter group을 포함한다. Group 내부 조건은 AND, include/exclude group은 각각 OR이며 scalar 조건과 nested 결과는 AND로 결합한다. Source manifest는 provenance별 source ID와 SHA-256을 기록하고 결과 blob은 인증된 download endpoint를 통해 제공한다.

### 2.8 감사·설정·보관

`audit_logs`: actor user/sensor, occurred_at, source IP, action, target type/id, result, request ID, safe detail JSON. 로그인, 분석 생성/취소, download, allowlist 변경, sensor 등록/해제, 설정/권한 변경, 삭제를 기록하며 secret/payload는 넣지 않는다.

`retention_policies`/`cleanup_runs`는 논리 설계다. 일반 정책 기본값은 Raw PCAP 7일,
Flow 30일, 분석 결과 180일, 감사 365일, heartbeat 30일이지만 상수만으로 전 영역 자동
삭제를 보장하지 않는다. 별도 account-security `auth_audit`는 기본 180일의 실제 maintenance
경로와 lifecycle 예외가 있으며 [authentication.md](authentication.md)를 따른다.

## 3. ClickHouse 분석 모델

현재 `ClickHouseFlowStore`가 생성하는 물리 table은 다음 두 개다.

- `flow_records`: `sensor_id`, `batch_id`, `record_index`, `timestamp`, `data String`,
  `ingested_at`. 정규화 Flow/프로토콜 특징은 `data` 안의 JSON에 보존한다.
- `flow_batch_ledger`: `sensor_id`, `batch_id`, `record_count`, `ingested_at`.

둘 다 `ReplacingMergeTree(ingested_at)`를 사용한다. 구형 배치의 데이터와 ledger는 별도 insert이다.
협상된 LIVE 배치는 `flow_records.batch_id`에 `delivery/v1/`로 시작하는 저장 키를 사용하고
`flow_batch_ledger`에는 쓰지 않는다. 작업별 순번과 저장 키로 행을 재조회해 검증한다.
이 검증은 ClickHouse와 작업 저장소에 걸친 단일 트랜잭션이 아니다. 일반 센서·시간창 조회는
해당 저장 키를 제외한다. 아래 3.1–3.3은 확장 논리/목표 모델이며,
별도 `flows`, `dns_events`, `packet_observations` table 등의 현재 구현 명세가 아니다.

### 3.1 `flows`

Flow logical key:

```text
(sensor_id, direction, ip_version, source_ip, destination_ip,
 source_port, destination_port, transport_protocol)
```

동일 key라도 idle timeout(기본 60초) 또는 capture 경계마다 별도 `flow_id`를 만든다.

필수 컬럼:
- `flow_id`, `dataset_id`, `job_id`, `capture_job_id`, `sensor_id`, `direction`
- `ip_version`, `source_ip`, `destination_ip`, nullable ports, `transport_protocol`
- `start_time`, `end_time`, `packet_count`, `total_bytes`
- `packet_size_min/max/avg`, `tcp_flag_counts`
- `bidirectional`, `payload_length_min/max/avg`
- `first_payload_hash`, `last_payload_hash`, `pcap_object_id`
- `payload_prefix_hash`, `first_payload_length`, `payload_entropy`,
  `payload_printable_ratio`, `payload_simhash`, `payload_feature_version`
- `ingest_batch_id`, `schema_version`

권장 partition/order: 월/일 partition, `(dataset_id, destination_ip, start_time, sensor_id)` order. 분석은 dataset/time predicate를 항상 포함한다.

### 3.2 프로토콜 메타데이터

별도 sparse tables를 사용한다.

- `dns_events`: query name/type, rcode, answer IP, TTL, TXT length/hash, request/response time.
- `http_events`: method, host, URI path, user-agent, status, content-length. body 제외.
- `tls_events`: SNI, ALPN, TLS version, cipher suites hash/list, hello fingerprints, certificate subject/issuer/SHA-256.
- `unknown_protocol_features`: first-N hash, payload length/entropy, bounded packet-size sequence, request/response ratio.

공통 키는 dataset/job/sensor/flow, event time, src/dst IP/port다. 민감 원문 대신 hash/statistics를 우선한다.

### 3.3 중복 제거와 관찰 보존

- `packet_fingerprints`: dataset, normalized 5-tuple, IP ID, TCP sequence, payload length/hash, timestamp bucket으로 dedup key를 계산한다.
- `packet_observations`: dedup key, sensor/interface, observed timestamp, direction을 보존한다.
- 정확한 패킷 필드가 없는 집계 Flow에서는 dedup confidence를 기록하고 무리하게 제거하지 않는다.
- logical count는 dedup canonical record에서 계산하되 multi-sensor detector는 observation table을 사용한다.

## 4. 도메인 값

### 방향
`INBOUND, OUTBOUND, BIDIRECTIONAL, UNKNOWN`. 판별 근거를 `direction_source`(`INTERFACE/VLAN/CIDR/BPF_RULE/NONE`)로 보존한다.

### Sensor 상태
`ONLINE, OFFLINE, DEGRADED, CAPTURING, ERROR`.

### Candidate severity
- 0–39 `LOW`
- 40–59 `MEDIUM`
- 60–79 `HIGH`
- 80–100 `CRITICAL`

### 비동기 리소스 상태
Durable export는 `QUEUED, RUNNING, COMPLETED, FAILED, CANCELLED`를 사용한다.
Index intent의 `PENDING/DEFERRED/...`와 analysis job 상태는 별도 계약이다.
모든 export/ingest 리소스에 하나의 공통 상태 enum을 적용하지 않는다.

## 5. 불변식

1. `candidate.score`는 0~100이며 evidence와 adjustments의 재계산으로 설명 가능해야 한다.
2. Candidate는 하나의 immutable analysis run에 속한다.
3. 동일 전역 idempotency key는 하나의 analysis job만 가리킨다. Export의 principal-scoped key와 구분한다.
4. 동일 sensor/batch ID의 재전송은 ingest ledger로 식별한다. ClickHouse data/ledger의
   별도 insert를 cross-store exactly-once commit 보장으로 확대하지 않는다.
5. `UNKNOWN` 방향을 추정값으로 변경하지 않는다.
6. dedup 후에도 관찰 센서 집합은 손실하지 않는다.
7. terminal job 상태 이후 새 state transition은 취소/재시도로 변경되지 않는다.
8. PCAP 삭제는 후보/증거를 cascade 삭제하지 않고 availability만 갱신한다.
9. 감사 로그는 append-only이고 비밀·Payload 원문을 포함하지 않는다.

## 6. API read model

후보 상세는 저장된 Candidate/evidence에 workflow·TI 등의 public projection을 결합한다.
Job 목록·일반 상세·상태 경로는 compact metadata를 사용하고 분석 queue에는 job reference를 전달한다.
Worker뿐 아니라 명시적 Flow review와 일부 evidence 작업도 `repo.get_job()`을 통해 저장된
flow/signature snapshot을 hydrate한다. PostgreSQL Flow 목록은 `job_flow_record_chunks`를
읽고 필터링하며 ClickHouse를 직접 조회하지 않는다. Pagination은 응답 크기를 제한하지만
해당 job snapshot 전체 로드나 5초 이내 응답을 자동 보장하지 않는다.

## 7. 마이그레이션·보관

PostgreSQL core는 `python -m c2hunter_controller.migrate`의 명시적 초기화/업그레이드와
`postgres_schema.py`의 version/layout fingerprint로 검증한다. Alembic을 사용하지 않는다.
계정 스키마는 별도 `python -m c2hunter_controller.auth_cli init` 단계다.
ClickHouse fresh schema는 `ClickHouseFlowStore`가 생성하고 기존 flow layout 변경은
`scripts/migrate-clickhouse-flow-layout.sh`로 명시적으로 수행한다. 순번 migration engine이나
모든 저장소를 포괄하는 통합 migration gate가 구현됐다고 간주하지 않는다.
CH shell의 확인/설정 검증, copy 실패·공간 부족·행 수 불일치 시 비공개 및 Controller 복구는
`controller/tests/test_clickhouse_migration_script.py`로 검증한다. 이 오프라인 명령 대역 테스트는
실제 ClickHouse SQL 실행·데이터 보존 검증을 대신하지 않는다.

파괴적 변경은 backup과 producer/consumer 호환성 검토 후 수행한다. 보관 정책별 cleanup과
참조 PCAP 만료 표시는 `TASKS.md` P5-001의 전체 수락 범위이며 미완료 항목을 유지한다.
