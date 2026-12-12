# C2Hunter MVP 아키텍처

개발 시 모듈별 변경 위치, 의존성 방향과 회귀시험은
[유지보수 가이드](maintainability.md)를 참고한다.

## 1. 목적과 설계 원칙

C2Hunter는 복수 Linux 센서가 관찰한 트래픽을 하나의 분석 컨텍스트로 결합해 규칙·통계 기반으로 DDoS 봇넷 C2 후보를 설명 가능하게 식별한다. MVP의 핵심은 **두 센서 → 수집/저장 → 상관분석 → API/UI 결과 → 후보별 PCAP**의 완전한 수직 슬라이스다.

설계 원칙은 다음과 같다.

1. 센서는 NAT/방화벽 내부에서 Controller로만 아웃바운드 연결한다.
2. 원시 패킷 대신 Flow/프로토콜 메타데이터를 기본 전송하고, Payload 원문 저장은 기본 비활성화한다.
3. 패킷·Flow 처리는 chunk/streaming으로 제한 메모리에서 수행한다.
4. 제어 영역(PostgreSQL)과 대용량 Flow 영역(ClickHouse), 객체 영역(MinIO)을 분리한다.
5. 비동기 작업은 durable queue와 영속 상태 머신을 사용하며 재시도·멱등성·부분 성공을 명시한다.
6. detector, 저장소, 캡처 backend, 객체 저장소는 인터페이스 경계로 격리한다.
7. 모든 결과는 점수뿐 아니라 입력 지표, 관찰 센서/단말/시간, 오탐 근거, PCAP 참조를 보존한다.
8. 방어적 수동 분석만 수행하며 C2 접속·명령·스캔·공격 재현 기능을 두지 않는다.

## 2. 런타임 구성

```text
Browser
  │ HTTPS / REST (/api/v1)
  ▼
Web UI (React/TypeScript/Vite)
  │
  ▼
Controller API (FastAPI)
  ├── Security middleware — account sessions/CSRF, RBAC, rate limiting
  ├── Observability middleware — request IDs, Prometheus metrics
  ├── PostgreSQL: 사용자/센서/작업/후보/감사/정책
  ├── Redis: analysis job/result list queue와 processing lease
  ├── ClickHouse: flow_records(JSON data) + flow_batch_ledger
  ├── MinIO: 회전 PCAP/후보 export/분석 산출물
  ├── Analysis Worker (c2hunter_worker) — 저장된 job snapshot의 detector/scoring
  ├── PCAP Offset Index Worker — structural/posting derived-data queue
  └── Dedicated PCAP Export Worker
       ├── PostgreSQL durable export queue + lease/retry/recovery
       ├── snapshot-bound scan/filter/serialize
       ├── optional Stage 12 posting→structural locator→bounded range plan
       ├── active sparse exact-range read / dense-or-failure sequential fallback
       ├── shadow sequential-authoritative parity comparison
       ├── metadata-last object publication
       └── terminal retention + staging orphan cleanup

Human routes use named accounts and server-side sessions by default, with CSRF on browser writes
and route-specific RBAC (VIEWER ≤ ANALYST ≤ ADMIN). Account initialization is explicit; see
`authentication.md` for readiness, session lifecycle and the legacy-token compatibility boundary.
Device routes do not use human session credentials: they validate `X-Sensor-Token` against the
stored sensor credential hash. Enrollment claim separately validates a one-time enrollment token.

Sensor A/B (Go)
  ├── AF_PACKET TPACKET_V3 capture (테스트: libpcap/offline PCAP)
  ├── direction classifier + flow aggregator + protocol metadata
  ├── rotating PCAP writer
  ├── file spool / backpressure
  └── outbound HTTPS / X-Sensor-Token + polling ► Controller REST API
```

Sensor Gateway는 Controller REST route의 논리적 경계이며 별도 gRPC 서버가 아니다.
현재 전송 계약은 ADR-0003의 HTTPS/token이다. `proto/sensor.proto`는 향후 전송 설계 초안이지
실행 계약이 아니다. Analysis Worker는 별도 프로세스로 실행한다.

### Authentication and authorization reference

The current human-authentication contract is documented in `authentication.md` and implemented
by the account-auth middleware/store and route policy. This is shared-team RBAC, not tenant
isolation; existing private investigation ownership remains a separate check. Legacy static
Bearer authentication is not an account-administration credential, and development login is
disabled by default and incompatible with account mode.

Sensor endpoints (`/sensors/register`, heartbeat, flow-batches, pcap-segments, agent-config)
validate `X-Sensor-Token` in the route handler. Enrollment tokens expire and are single-use;
agent tokens are hash-checked and can be rotated/revoked. Agent tokens do not have a certificate
identity or an automatic expiry field. HTTPS server-certificate trust is distinct from sensor
identity. Controller-to-sensor inbound connections are not required.

## 3. 컴포넌트 경계와 책임

### 3.1 Sensor Agent (`sensor/`)

**소유 책임**
- YAML/환경변수 설정 검증, 인터페이스 탐색, 명시적 방향 분류
- AF_PACKET 기반 캡처, BPF/CIDR/port/protocol/IP version/direction 필터
- Flow key 집계, 60초 기본 idle timeout, 프로토콜 특징 추출
- 작업별 선택적 PCAP 회전(기본 1GB/5분), object upload
- 등록/heartbeat, agent-config polling, batch upload. 현재 Controller가 전달하는 heartbeat
  간격은 15초이고 configuration polling 간격은 1초다(초기 명세의 10초와 구분).
- 메모리 queue → 디스크 spool → batch 축소 → 재시도 → 삭제/중지의 backpressure
- batch ID, 로컬 ACK 상태, 데이터 손실 통계

**비소유 책임**
- C2 점수 계산, allowlist 적용, 사용자 인증, 전역 센서 상관분석

캡처 backend는 `LiveCapture`(TPACKET_V3), `PcapCapture`(테스트/개발), `OfflineReader`로 분리하고 동일한 packet event를 flow 계층에 전달한다. 판별 근거가 없으면 방향은 반드시 `UNKNOWN`이다.

### 3.2 Sensor Gateway / Controller API (`controller/`)

**소유 책임**
- HTTPS `X-Sensor-Token` identity 검증, 등록/heartbeat/기능 협상(ADR-0003)
- 센서/그룹/태그/활성 상태 관리와 원격 작업 명령 발행
- `/api/v1` REST, OpenAPI, pagination/filtering/sorting
- 분석 요청 idempotency, 상태 머신, 사람 권한(ADMIN/ANALYST/VIEWER)과 별도 sensor credential
- 감사 로그, 구조화 오류, health/readiness/metrics
- 저장소 접근 조정 및 인증된 Controller-mediated download

Controller가 센서에 직접 inbound 접속하지 않는다. 센서는
`GET /api/v1/sensors/{sensor_id}/agent-config`로 desired configuration과 `capture_jobs`를
polling하고 heartbeat 및 batch/segment 업로드로 관측 상태와 결과를 보고한다.

### 3.3 Ingestion (`controller/.../storage.py`)

- Sensor 인증과 Flow batch 요청 validation 뒤 `FlowStore.ingest_batch()`로 전달한다.
- ClickHouse 경로는 `(sensor_id,batch_id)`를 `flow_batch_ledger`에서 조회하고,
  새 batch의 `flow_records`를 JSONEachRow로 insert한 뒤 ledger를 기록한다.
  PostgreSQL의 원자적 ingest claim이나 두 ClickHouse insert의 단일 transaction은 아니다.
- 성공 응답으로 ACK하며 sensor 재전송 시 기존 ledger의 record count를 반환한다.
- 일반 C2 분석은 저장된 Flow snapshot을 사용한다. 별도 packet dedup helper가 있지만
  이 ingestion/Controller/worker 경로에서 packet-level canonical dedup을 수행하지 않는다.

### 3.4 Analysis Worker (`analysis/`)

- `AnalysisContext`는 정규화된 Flow 목록, 내부 CIDR, threshold/분석 옵션과 시각을 제공한다.
  일반 C2 경로는 heartbeat clock offset을 context에 주입하지 않으며 chunked query API가 아니다.
- 각 detector는 `Detector.analyze(context) -> Iterable[Evidence]` 공통 계약을 구현한다.
- detector는 증거만 산출하고 최종 합산은 scoring 모듈이 수행한다.
- candidate IP 단위로 증거를 합산·감점하고 0~100 clamp 및 severity를 계산한다.
- 분석가가 승인한 활성 Payload signature의 job별 immutable snapshot을 exact/structural
  detector에 전달한다. 단일-host 복합 beacon과 analyst signature도 동일 Evidence/score
  계약을 사용한다.
- 동일 원천 데이터는 변경 불가능한 capture dataset으로 취급하며 재분석은 새 job/run과 파라미터 snapshot을 생성한다.
- `ddos_attack`은 C2 candidate와 분리된 target 중심 report를 생성한다. TCP/UDP/ICMP flood 형태,
  victim-side inbound 또는 participant-side outbound 역할, 방어 자원 고갈 목적 가설과 대응 code를
  bounded하게 산출하며 Candidate/TI/MISP/C2 AI 자동화를 호출하지 않는다.

### 3.5 Web UI (`web/`)

UI는 REST API만 사용한다. TanStack Query로 서버 상태를 관리하고 하나의 컴포넌트 라이브러리를 일관되게 사용한다. Dashboard, Sensor, 분석 생성/진행, 후보 목록/상세, Flow review와 명시적 Payload 미리보기, C2/BENIGN 라벨, versioned Payload signature 관리, PCAP export, Allowlist 화면을 제공한다. 인증과 권한 판정의 권위는 서버에 있으며 UI 숨김만으로 권한을 구현하지 않는다.

DDoS report는 한 verdict, 공격 유형/관찰 역할/목적 가설, 우선 대응을 먼저 표시하고 측정 사실,
불확실성, 전체 finding과 coverage를 bounded disclosure로 제공한다. ko/en 번역은 닫힌 local code
registry를 사용하고 알 수 없는 code는 raw text를 반사하지 않고 fail closed한다.

### 3.6 저장소

| 저장소 | 권위 데이터 | 접근 주체 |
|---|---|---|
| PostgreSQL | identity, sensor/group, job/run/state transition, compact job metadata, immutable normalized job-flow payload, job별 Payload signature snapshot, flow label/signature provenance, candidate/evidence summary, allowlist, pcap object/export, audit, retention config, ingest ledger. Job metadata, job-flow JSONB, signature snapshot은 물리적으로 분리한다. | API/Worker |
| ClickHouse | flow, protocol metadata, time buckets, packet fingerprint 및 sensor observation | Worker/API read model |
| MinIO | raw uploaded/rotated PCAP, filtered export, benchmark/report artifact | Sensor/API/Worker |
| Redis | job-ID queue message, short-lived cache/lock; 분석 payload 원문은 저장하지 않음 | API/Worker |

Redis는 시스템 기록의 권위 저장소가 아니다. 작업 상태는 PostgreSQL이 권위이며 queue redelivery가 안전해야 한다. Controller의 목록·상세·스케줄러 경로는 compact metadata만 읽고, Worker가 분석을 시작할 때만 job ID로 immutable flow payload와 해당 job의 Payload signature snapshot을 로드한다.

## 4. 주요 데이터 흐름

### 4.1 센서 등록과 heartbeat

1. 센서는 HTTPS로 일회성 enrollment token을 claim하고 Sensor ID와 agent token을 받는다.
2. 이후 등록/heartbeat/configuration/업로드 요청에 `X-Sensor-Token`을 보내며 Controller는
   해당 Sensor ID의 token hash와 폐기 상태를 검증한다.
3. Controller는 기능/인터페이스/방향/시간/디스크/drop 정보를 저장한다.
4. 센서는 전달받은 heartbeat 간격에 따라 상태·자원·capture·queue·오류를 전송한다.
   현재 API 응답은 15초를 지정한다.
5. Controller는 수신 시각과 센서 시각 차이를 측정한다. 2초 초과 시 `DEGRADED`, 결과에 clock warning을 남긴다.
6. heartbeat timeout 시 `OFFLINE`으로 파생하되 마지막 보고 상태와 구분해 보존한다.

### 4.2 실시간 분석

1. ANALYST가 `idempotency_key`와 capture/analysis 조건으로 job 생성.
2. API가 센서/그룹, 시간, 필터, 한도를 검증하고 immutable parameter snapshot 생성.
3. 상태: `CREATED → WAITING_FOR_SENSOR → CAPTURING`.
4. 선택 센서의 agent-config polling 응답에 해당 작업의 `capture_jobs`를 제공한다.
5. 센서는 종료 조건 중 최초 충족까지 캡처하고 Flow batch/선택적 PCAP을 업로드한다.
6. 상태: `UPLOADING → INGESTING`; ingestion watermark가 완료되면 `ANALYZING`.
7. Controller는 payload가 아닌 job ID만 queue에 넣고, Worker가 PostgreSQL에서 해당 job의 immutable flow payload와 versioned signature snapshot을 한 번 로드해 detector와 scoring을 실행하고 후보/evidence를 저장한다.
8. 전 센서 성공은 `COMPLETED`, 일부 실패지만 분석 가능하면 `PARTIALLY_COMPLETED`, 분석 불능은 `FAILED`.
9. 모든 전환 시각·행위자·이유를 audit/state transition에 기록한다.

취소는 terminal state에 대한 멱등 명령이다. Controller는 pending/capturing 센서에 cancel을 전달하고 worker cooperative cancellation 후 `CANCELLED`로 수렴시킨다.

### 4.3 과거 데이터 재분석

기존 capture dataset/time range를 참조해 새 analysis run을 만든다. 원 Flow/PCAP은 복제하지 않고 profile/threshold/allowlist snapshot은 새로 고정한다. 원본 보관 만료로 불완전하면 요청 검증 또는 결과 warning으로 명시한다.

### 4.4 필터 기반 PCAP export

1. Controller가 auth/RBAC/rate limit, candidate ownership, normalized filter와 immutable recursive provenance snapshot을 검증한다. Snapshot은 source generation, ordered source manifest(size/SHA 포함), effective limits와 policy version을 고정한다.
2. 기본 `hybrid` admission은 trusted planned source bytes ≤32 MiB **and** trusted packets ≤100,000일 때만 shared executor를 동기 실행한다. 초과 또는 unknown work는 PostgreSQL `pcap_export_jobs` durable queue로 간다. Principal-scoped idempotency/coalescing lookup 뒤에만 새 async capacity를 검사한다.
3. Dedicated PCAP export worker는 분석/AI Redis queue와 분리되어 oldest-eligible row를 claim한다. PostgreSQL에서는 `FOR UPDATE SKIP LOCKED`, opaque lease token, heartbeat, attempt-bound compare-and-set을 사용한다. Lease expiry는 transient-only bounded retry로 복구하며 stale worker write/publication은 거부한다.
4. Worker와 sync path는 같은 executor를 사용한다. 고정 snapshot의 source를 순서대로 size/SHA 검증하고 one-pass filter, boundary-aware PCAP/PCAPNG serialize, independent reparse를 수행한다. Progress/cancellation checkpoint는 cooperative이며 source/packet/block 경계를 보존한다.
5. Async publication은 immutable attempt staging upload와 remote-size verification 후 lease/cancellation/parent/generation을 transaction에서 재검사하고 artifact metadata와 `COMPLETED`를 마지막에 기록한다. Losing attempt와 age-qualified unreferenced orphan만 정리하며 public metadata가 incomplete bytes를 가리키지 않는다.
6. Lifecycle은 `QUEUED → RUNNING → COMPLETED|FAILED|CANCELLED`, transient `RUNNING → QUEUED`만 허용하고 terminal은 sticky다. `sync_only` rollback에서도 기존 async status/cancel/download와 worker는 drain 완료까지 유지한다. Analysis-job 삭제는 active export가 있으면 `409 JOB_HAS_ACTIVE_PCAP_EXPORT`다.
7. Download는 completed artifact만 Stage 7의 full pre-header size/SHA validation과 bounded spool을 거쳐 제공한다. Active/cancelled/failed state는 각각 stable `409`를 반환한다. Retention은 terminal age, row count, retained artifact bytes의 세 독립 bound와 unreferenced staging orphan age를 적용한다.

## 5. 작업 상태 머신

```text
CREATED → WAITING_FOR_SENSOR → CAPTURING → UPLOADING → INGESTING → ANALYZING
   │              │                │           │           │          │
   └──────────────┴────────────────┴───────────┴───────────┴──────────┼→ FAILED
                                                                    ├→ COMPLETED
                                                                    └→ PARTIALLY_COMPLETED
비종료 상태 ──cancel──► CANCELLED
```

허용 전이는 서비스 계층 한 곳에서 검증하고 DB transaction 안에서 현재 상태 조건부 갱신과 transition/audit append를 함께 수행한다. 재시도는 같은 단계의 idempotent operation이며 상태를 역행시키지 않는다.

## 6. 신뢰성·성능

- Flow batch는 bounded 크기로 ClickHouse에 insert한다. 현재 snapshot 조회는 시간/센서
  predicate와 ClickHouse 메모리·thread 한도를 적용하지만 응답을 읽어 Python tuple로 만든다.
  일반 C2 detector도 Flow 목록을 사용하므로 Polars 또는 end-to-end streaming 구현으로 표현하지 않는다.
- 100만 패킷 benchmark는 wall time, peak RSS, 각 단계 처리량을 JSON/Markdown에 기록한다. 목표는 180초, Controller peak RSS < 8GB, OOM/데이터 손실 없음은 필수다.
- 센서 100,000 PPS/drop ≤1%는 목표치로 측정·기록한다.
- 현재 분석 worker는 Celery가 아니라 Redis list 기반 `RedisQueue`를 사용한다.
  processing lease 만료 작업을 재전달하고 결과 enqueue와 입력 ACK를 Redis Lua로 묶는다.
  Controller도 결과 claim/lease/recovery/ACK를 소유한다. 이를 exactly-once 실행이나
  Celery `acks_late` 설정으로 설명하지 않는다. ADR-0001의 Celery 선택은 과거 설계 기록이다.
- 대용량 job-flow payload와 signature snapshot은 compact metadata와 별도 저장하고 queue에는 reference만 전달한다. 상태 전환, 이력 조회, 완료된 UI 화면은 이를 재직렬화하거나 반복 polling하지 않는다.
- readiness는 PostgreSQL/Redis/ClickHouse/MinIO 연결을 검사하고 health는 프로세스 생존만 검사한다.
- cleanup은 작은 page 단위로 삭제하고 참조 PCAP 만료를 결과에 반영한다.

## 7. 보안·개인정보

- Sensor→Controller 및 사용자 API는 운영 환경에서 HTTPS를 사용한다. Sensor identity는
  enrollment/agent token으로 검증하며 회전·폐기를 지원한다(ADR-0003). mTLS는 미구현이다.
- 비밀은 환경변수/secret mount로 주입하며 저장소에 평문 비밀번호·개인키를 두지 않는다.
- RBAC를 API와 object download 모두에 적용한다.
- Pydantic/REST validation, 구조화 error code, object key allowlisting으로 입력 경계를 방어한다.
- Payload 저장 opt-in, 기본 hash/statistics-only. 실제 운영 PCAP은 저장소/테스트 fixture에 포함하지 않는다.
- 로그인, 작업, export/download, allowlist, sensor, 설정, 권한, 삭제를 append-only audit로 기록한다.

## 8. 관측성

모든 서비스는 `timestamp, level, service, component, job_id, sensor_id, request_id, message, error` 필드의 JSON 로그를 사용한다. `/metrics`는 명세의 packet/drop/flow/spool/job/duration/candidate/storage/queue/API latency 지표를 Prometheus 형식으로 노출한다. request/job/sensor ID를 로그·task·DB transition에 전파한다.

## 9. 배포와 검증 경계

Docker Compose 서비스와 profile의 권위는 `docker-compose.yml`이다. Sensor A/B의 실제 ONLINE 및
수집 수락은 별도 검증 대상이다. `make setup`은 의존성과 개발 디렉터리를 준비하지만 Sensor
인증서를 발급하지 않는다. HTTPS 인증서/신뢰 체계와 계정 초기화는 운영자가 별도로 준비하며
`deployment.md`, `authentication.md`를 따른다. 필수 Make target 및 최종 검증 순서는
`TASKS.md`의 `CMD-*`, `VAL-*`가 단일 권위다.

## 10. MVP 이후 확장점

캡처 backend, `Detector`, flow repository, object repository, queue adapter 인터페이스를 통해 고속 캡처·분산 worker·다른 object store를 추가할 수 있다. MVP에는 TLS 복호화, ML 분류, 능동 스캔/접속, Kubernetes, 장기 빅데이터 클러스터를 구현하지 않는다.
