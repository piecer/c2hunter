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

- Sensor 인증 후 구형 Flow batch는 기존 검증을 거쳐 `FlowStore.ingest_batch()`로 전달한다.
- ClickHouse 경로는 `(sensor_id,batch_id)`를 `flow_batch_ledger`에서 조회하고,
  새 batch의 `flow_records`를 JSONEachRow로 insert한 뒤 ledger를 기록한다.
  PostgreSQL의 원자적 ingest claim이나 두 ClickHouse insert의 단일 transaction은 아니다.
- 성공 응답으로 ACK하며 sensor 재전송 시 기존 ledger의 record count를 반환한다.
- records insert 뒤 ledger 저장/응답이 실패해 같은 batch를 재전송하면 물리 row가
  중복될 수 있다. snapshot은 `(sensor_id,timestamp,batch_id,record_index,data)`의
  정확한 중복만 제거하여 background merge 전후에도 동일한 재전송을 한 번 반영한다.
  서로 다른 batch/index의 같은 내용은 별도 관측으로 보존한다. DISTINCT 한도 초과는
  부분 성공 대신 오류로 종료한다. 이 처리는 누락 batch 검출이나 conflicting retry의
  영구 증거 보존, terminal receipt 또는 capture completeness를 보장하지 않는다.
- 시간창 조회는 시작과 끝을 모두 포함한다. ClickHouse에서 두 경계는 저장 컬럼과 같은
  `DateTime64(6, 'UTC')` 정밀도로 해석해 밀리초 단위 절삭으로 인한 누락을 피한다.
- 별도 내부 `put_delivery`/`read_delivery`는 센서와 `delivery/v1/` 물리 키로 배치를
  구분한다. Memory는 불변 행을 분리 보관하고 ClickHouse는 기존 `flow_records`에
  저장하되 일반 시간창에서 이 키를 제외한다. ledger의 건수만으로 일치를 판정하지 않는다.
  중간에 일부만 저장된 경우 기존 인덱스의 내용이 원본과 모두 같을 때만 빠진 행을 보충한다.
  조회는 순서·건수·바이트 수·해시·센서를 확인하며, 부재와 불일치 및 조회 오류를 구분한다.
  응답이 선언된 길이보다 일찍 끊긴 경우는 전송 오류로, 끝까지 받은 잘못된 행이나
  읽기 한도까지 개행이 없는 행은 무결성 오류로 처리한다. 어느 쪽도 복구 쓰기를 시작하지 않는다.
- 내부 `CaptureDeliveryStore`는 작업과 센서 설정에 연결한 스트림별로 배치 순번을
  예약한다. 원본 레코드는 FlowStore에만 쓰고, 작업 저장소에는 원문·정규화 해시와
  저장 키, 건수, 크기, 상태를 비공개로 둔다. FlowStore 입출력은 작업 저장소의 잠금 밖에서
  수행한다. 정확한 재조회 뒤 작업 상태와 예약 버전을 다시 확인하며, 새 `VERIFIED` 상태는
  커밋 뒤 다시 읽는다. 같은 순번으로 다른 내용이 오면 최초 예약을 보존하고 충돌을 기록한다.
  두 저장소는 하나의 트랜잭션이 아니다. 응답이 유실되면 같은 원문으로 재시도한다.
- `declare_end`는 발신자가 선언한 마지막 순번을 저장한다. 이미 예약된 순번을 배제하는 선언,
  다른 종료 순번의 재선언, 선언 범위를 벗어난 배치는 충돌로 기록하며 최초 할당을 바꾸지 않는다.
  `census`는 한 번에 최대 128개씩 읽고 각 페이지와 반환 전에 작업 상태·종료 시각·버전을
  확인한다. `RESERVED`는 도착했지만 아직 검증되지 않은 배치다. 선언이 없으면 미도착 건수는
  알 수 없다. 선언 범위의 검증은 전체 캡처의 완결성이나 현재 FlowStore 데이터의 재검증이
  아니다. 협상한 센서는 같은 인증 경로에서 `open`으로 시작한 스트림에만 배치를 보낸다.
  `end`가 배치보다 먼저 도착할 수 있으며 `end`에 대한 응답은 종료 선언의 수신 확인일 뿐이다.
- 센서는 같은 프로세스에서 동일한 센서·캡처 ID와 한도를 유지하는 동안 인터페이스 교체나 설정
  재적용 후에도 사용한 패킷·바이트를 이어서 센다. 마지막 배치 생성 실패도 사용량을 돌려주지
  않으며, `ERROR`를 정상 한도 도달로 통지하지 않는다. 할당 제거가 확정되면 사용량을 해제한다.
  로컬 `capture.duration_seconds`는 리더별로 필터 적용 전 첫 수집 구간 내 패킷부터 적용한다.
  이 제한이 요청 종료보다 빠르면 센서의 `DURATION`을 v1에서는 `CANCELLED`로 보내며, 요청 구간
  전체가 관측됐다고 간주하지 않는다. 한 인터페이스가 먼저 종료되면 남은 리더만으로 전체 설정
  갱신을 확정하지 않고, 기존 사용량을 보존하는 교체 경로를 사용한다.
- 빈 작업 목록을 받은 시점에 이미 만료된 작업은 읽기 완료를 별도로 확인한다. 아직 만료되지
  않은 작업은 등록 응답이 늦어져도 취소로 처리한다. 취소 전에 큐로 인계된 패킷은 보존하고,
  그 이후에 인계된 패킷은 시각이 과거라도 취소 작업에 넣지 않는다. 취소 전에 이미 인계된
  리더의 입출력 오류와 최종 저장 실패는 `ERROR`로 보고한다. 취소 이후의 읽기 오류는 이미
  취소된 작업의 종료 사유를 바꾸지 않는다.
- 일반 C2 분석은 저장된 Flow snapshot을 사용한다. 별도 packet dedup helper가 있지만
  이 ingestion/Controller/worker 경로에서 packet-level canonical dedup을 수행하지 않는다.
- 선택 기능 `C2HUNTER_C2_OBSERVATIONS_ENABLED`의 기본값은 `false`다. C2 LIVE 및 PCAP
  신규 작업에서만 수집 버전을 정한다. 활성화 전 Controller와 Worker를 호환 버전으로
  함께 준비한다. 이후 설정 변경은 이미 만든 작업이나 재분석의 수집 버전을 바꾸지 않는다.
  센서는 별도 허가를 받은 스트림만 관측하며, PCAP은 저장된 캡처에서 패킷별로 처리한다.
  기존 구형 레코드·일반 시간창·인라인 요청으로부터 관측값을 새로 만들지 않는다.
- 센서는 같은 부팅에서 센서·수집 ID별로 쓴 관측 한도를 인터페이스와 재배정 사이에 공유한다.
  허가 없는 배정도 포함해 최대 4,096개를 기억한다. 이후 기억할 수 없는 신규 배정에서는
  일반 Flow만 보낸다. 상세 표본 추적은 한 허가당 동시에 최대 2,048개, 같은 방향의 IP 쌍당
  최대 8개다. 관측을 켠 집계에서만 IPv6 Hop-by-Hop 뒤 TCP 데이터에 섞인 것으로 확인된
  링크 패딩을 제외해 길이·해시·payload 패킷 수를 계산한다. 원본 프레임은 변경하지 않는다.
- 새 관측 배치는 `flow-batch-spool-v2`에 요청 본문 바이트와 해시를 그대로 보관한다.
  재시도 때 요청을 다시 만들지 않으며, 관측 없는 배치의 보관 형식은 바꾸지 않는다.
  구형 센서는 이 새 형식을 읽지 못하므로 **다운그레이드 전에 관측 배치 전송을 완료**해야 한다.
- 관측은 방향별 첫 payload의 제한된 헤더와 패킷 간격을 바탕으로 한다. 첫 payload가
  16 KiB를 넘거나 불완전하면 다음 패킷에서 대신 찾지 않는다. 연결 재조립이나 복호화를
  하지 않으며 경로, UA, 질의 이름, 본문을 새 필드에 넣지 않는다. 기존 허가된 도메인 및
  payload 특징 수집과 별개다. ACK·빈 flush와 패킷 크기의 최솟값·최댓값은 이벤트가 아니다.

### 3.4 Analysis Worker (`analysis/`)

- `AnalysisContext`는 정규화된 Flow 목록, 내부 CIDR, threshold/분석 옵션과 시각을 제공한다.
  일반 C2 경로는 heartbeat clock offset을 context에 주입하지 않으며 chunked query API가 아니다.
- 각 detector는 `Detector.analyze(context) -> Iterable[Evidence]` 공통 계약을 구현한다.
- detector는 증거만 산출하고 최종 합산은 scoring 모듈이 수행한다.
- C2 입력은 관측 문자열이 있는 행에만 해당 근거를 유지한다. 표본은 요청 횟수나 확정된
  beacon이 아니며 기존 점수에 가중하지 않는다. Controller는 한도와 선택을 적용한 스냅샷에
  예상 요약을 고정하고 Worker는 실제 정규화한 입력 전체에서 요약을 다시 계산한다.
  새 결과가 예상과 다르면 정상 완료로 게시하지 않는다. 세부 계약은 `docs/data-model.md` 참조.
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
6. 종료 시 `UPLOADING`으로 전환한다. `end_time + flow_ingestion_grace_seconds`부터 배치 검증과 종료 선언을 확인한다. 협상했지만 아직 덜 받은 경우에만 최대 10초의 추가 전달 시간을 준다. 기한은 재시도 때 연장하지 않는다. 이후 첫 처리 주기에 수신 범위를 닫고 FlowStore를 다시 읽어 `INGESTING → ANALYZING`으로 진행한다. 이 기한은 DB 작업과 분석까지 포함한 응답시간 보장이 아니다.
7. Controller는 LIVE 스냅샷 확정 또는 비동기 재분석 접수와 같은 트랜잭션에 전송 대기 상태를 기록한다. 커밋 후 Redis에는 job ID와 중복 방지·시도 확인용 식별자만 보낸다. 전송을 확인하지 못하면 다음 처리 주기나 같은 요청의 재시도 때 저장된 작업을 같은 메시지 ID로 다시 보낸다. Worker는 PostgreSQL에서 불변 flow와 signature 스냅샷을 로드해 분석한다. 로컬 메모리 큐는 작업 본문도 전달한다.
8. Worker 분석 성공은 `COMPLETED`, 분석 실패는 `FAILED`로 저장한다. 분석 성공은 전 센서의 수집·전달 완료를 뜻하지 않는다.
9. 모든 전환 시각·행위자·이유를 audit/state transition에 기록한다.

새 LIVE FlowStore snapshot은 `capture_delivery`(version `capture-delivery-v1`, scope `FLOW_DATASET`, 실제 `dataset_id`)를 고정한다. 구형 센서만 있는 경우 `UNCONFIRMED`와 `TERMINAL_RECEIPT_UNAVAILABLE`을 유지하고 센서별 불확실성은 `capture_sensor_coverage`에서 확인한다. 협상한 경우 `capture_delivery.sensors`에 센서·인터페이스·부팅·스트림별 선언과 검증 집계를 기록한다. 확인된 누락·충돌·유실·시간창 부족은 `PARTIAL`, 계측 공백이나 누락된 종료 선언은 `UNCONFIRMED`다. 모든 참여자의 설정된 인터페이스, 관측 구간, 종료 선언, 순번별 저장 및 재조회, 손실 계측이 일치할 때만 `COMPLETE`가 가능하다. 불완전한 캡처는 `capture_incomplete=true`와 경고를 함께 제공하며 network/DDoS 보고서에 `PARTIAL_CAPTURE`를 적용한다. inline/PCAP/HISTORICAL은 LIVE 수집 판정 대상이 아니며 PCAP 파일의 전달 완료도 이 판정에 포함되지 않는다.

일반 재분석은 저장된 원본과 불확실성을 그대로 사용한다. 원본 데이터셋 확정 후 같은 스트림에서 추가 검증된 레코드는 별도 집계한다. `refresh_live_delivery`를 명시한 재분석만 새 데이터셋을 만들며 구형 센서의 기존 기여분은 다시 조회하지 않는다. 원본을 소급 변경하지 않는다. 창을 걸치는 구형 집계는 중첩 사실을 표시하고 창 안의 정확한 수치로 계산하거나 시간 비율로 배분하지 않는다.

시간 경계는 두 단계에서 다르게 적용한다. Go 센서는 패킷 시각이 시작 이상, 종료 미만인 경우에만 그 작업에 포함한다. 종료 시각과 같은 패킷은 다음 창에 속할 수 있다. Controller는 이미 저장된 집계의 시작과 마지막 관측(`timestamp + duration_seconds`)이 각각 요청 창의 양 끝과 같아도 허용한다. 이 저장 행 판정은 구형 생산자와 호환하기 위한 것이며 센서에 종료 시각의 패킷을 추가로 수집하라고 지시하지 않는다.

취소된 작업의 재취소는 멱등이며, 이미 완료되거나 실패한 작업에 대한 취소는 409다. 센서는 다음 설정 조회에서 더 이상 할당되지 않은 작업을 제외한다. `CANCELLED`는 작업 저장소의 판정이며 모든 센서와 worker가 즉시 종료됐다는 확인은 아니다.

### 4.3 과거 데이터 재분석

`HISTORICAL`은 센서와 시간창을 기준으로 일반 FlowStore 레코드를 선택한다. 협상된 LIVE 배치는 작업마다 다른 필터와 집계 경계를 가질 수 있어 이 조회에서 제외한다. 같은 패킷이 여러 작업에 포함될 수 있으므로 이들을 합쳐 과거 트래픽으로 세지 않는다. 해당 시간창에 협상된 배치만 있으면 `HISTORICAL` 결과는 비어 있을 수 있다.

특정 LIVE 작업의 데이터를 다시 분석하려면 해당 작업의 `reanalyze`를 사용한다. 기본 요청은 확정된 `dataset_id`와 당시 수집 근거를 재사용하고, 새 작업에 분석 조건과 분석할 행을 저장한다. 지연 배치를 반영하려면 4.2절의 명시적 갱신을 사용한다.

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
