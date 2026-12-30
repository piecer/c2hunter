# 외부 API 참조 (External API Reference)

## 분석별 Candidate 선정 상한

일반 분석 및 `POST /api/v1/pcap-analysis-jobs/initiate` JSON의
`analysis.max_candidates`는 **1~10,000의 정수**, 기본 **100**이다.
단일 요청 PCAP 업로드(`POST /api/v1/pcap-analysis-jobs`)는 같은 이름의 query parameter를
사용한다. 재분석 요청의 최상위 `max_candidates`는 선택 사항이며 생략하면 원본 설정을
상속한다. 0은 무제한을 의미하지 않으며 거부된다.

점수 기준을 통과한 후보를 점수 내림차순·동률 IP 오름차순으로 제한한다. 통신 상태 후보도
공통 상한에 포함한다. `candidate_count`는 실제 저장된 수이며, 작업의
`candidate_selection`은 `limit`, `eligible_count`, `selected_count`, `omitted_count`,
`truncated`를 제공한다. 기존 저장 후보는 변경하지 않으며 원본 flow는 유지한다.
별도 AI/BEHAVIOR 발견 풀과 DDoS/Network 관찰 결과에는 이 선정 정책을 적용하지 않는다.

## C2 정책 버전과 최초 게시 기록

일반 분석·단계별 PCAP 등록 JSON의 `analysis.c2_policy_version`과 단일 요청 PCAP의
`c2_policy_version` query는 생략하거나 `legacy`로 지정하면 기존 정책을 쓴다. 이때 저장·응답에
버전 필드가 없을 수 있다. C2에서만 `service-v1`을 명시할 수 있다. 기본 최소 점수 0, 후보 100개,
단일 호스트 옵션 OFF는 그대로다. 이 옵션은 해당 작업의 실제 후보 선정에 적용된다. 비교하려면
원본을 보존하고 별도 키로 재분석한다. 기존 자동 조회 설정이 적용될 수 있으므로 격리 평가에서는
외부 연동을 사용하지 않는다.

- `command_correlation_window_seconds`: 1~30초, 기본 10. `service-v1`에서만 적용한다.
  구형 작업은 저장된 요청값과 관계없이 기존 30초 의미를 유지한다.
- 재분석은 두 값을 상속한다. 최상위 필드로 명시적으로 덮어쓸 수 있으며 창을 변경하려면
  결과 정책이 `service-v1`이어야 한다. `null`로 상속을 요청할 수 없다.
- 일반·PCAP의 C2 요청 중 한쪽이라도 `service-v1`이면 같은 키에 다른 정책이나 요청을
  보낼 때 `409 C2_POLICY_IDEMPOTENCY_CONFLICT`가 발생한다. 기존 대상 IP·재분석 요청 충돌 검사가
  우선한다. 두 요청 모두 `legacy`이고 별도 요청 식별 정보가 없으면 후보 수 등 일부 옵션을
  바꿔도 기존 작업이 반환될 수 있다. 조건을 바꿔 비교하려면 새 키를 사용한다.
- `service-v1`은 `non_well_known_port_exclusions`를 중복 포함 65,536개로 제한한다.
  제외 포트와 대용량 감점 임계값 정수의 절댓값은 최대 4,096비트다. 요청에 포함된 흐름의
  양쪽 주소는 영역 식별자 없는 IP여야 한다. 위 조건에 맞지 않는 새 입력은 `422`로 거부한다.
  IPv6 표기가 달라도 분석에서는 같은 주소로 처리하며 저장된 원문과 Flow ID는 바꾸지 않는다.
- `service-v1`에서 표준 표기로 변환해야 하는 IP는 양쪽 주소를 합쳐 데이터셋당 서로 다른
  변환 결과 16,384개까지 허용한다. 이미 표준 표기인 주소는 세지 않으며 같은 결과는 한 번만
  센다. 대상 IP나 흐름 필터로 잘라내기 전에 검사한다. 한도 초과나 잘못된 주소가 있으면
  인라인 요청은 `422`, 보존 데이터를 사용한 재분석은 `409 REANALYSIS_SOURCE_INVALID`로
  거부한다. 예약 후 Worker에서 확인된 경우 후보를 게시하지 않고 `ANALYSIS_EXECUTION_FAILED`로
  실패한다. 앞부분만 분석한 결과로 대체하지 않는다.
- 일반 요청의 `service-v1` 인라인 흐름 하나에 `tcp_flags` 키가 65,536개를 넘으면
  요청 식별용 정렬 전에 `422 C2_POLICY_BINDING_LIMIT`로 거부한다. 작업이나 요청 키를
  예약하지 않는다. 허용된 요청은 목록 순서와 원래 흐름 값을 모두 비교하며 일부만 비교하지 않는다.
- 새 `service-v1` 작업의 설정과 저장된 허용 목록을 합친 결과가 게시 기록의 처리 한도를 넘거나
  저장된 페이로드 서명 묶음을 검증할 수 없으면 `409 C2_POLICY_SNAPSHOT_INVALID`로 거부한다.
  이때 작업이나 요청 키를 예약하지 않는다. 단계별 PCAP 업로드는 파일을 받기 전에 최종 데이터셋 ID,
  센서 ID와 마이크로초 단위 시각이 차지할 최대 길이까지 계산한다. 패킷·바이트 제한이 있는
  LIVE 수집은 조기 종료 시 Controller가 기록할 시각 길이까지 계산한다. 이전에 성공한 요청을
  같은 조건으로 재시도할 때는 현재 설정으로 다시 평가하지 않는다.
- 완료된 새 정책 작업 상세의 `c2_policy_coverage`는 버전, `traced_peer_count`, `scored_count`,
  `eligible_count`, `selected_count`, `warnings`만 제공한다. `TRACE_TRUNCATED`이면 개별 누락
  이유를 추정하지 않는다. `COMMAND_LEGACY_FALLBACK`과 `SERVICE_SCOPE_FALLBACK`은 각 단계에서
  기존 방식을 사용했음을, `SERVICE_SCOPE_AMBIGUOUS`는 서비스 귀속이 불확실함을 나타낸다.
  `SERVICE_POLICY_APPLIED`는 서비스별 채점 실행 표시이지 탐지 성공 표시가 아니다.
  호환되지 않는 Worker 결과는 후보를 게시하지 않고 `INVALID_C2_RESULT`로 실패한다.

## Candidate 자동 위협 인텔리전스

분석 결과에 C2 Candidate가 저장되면 Controller는 저장된 Integration settings에 따라
외부 공급자를 조회한다. `C2HUNTER_CANDIDATE_AUTO_ENRICHMENT_LIMIT`은 정책 최초 생성 시
일반 자동 조회 대상 수의 초기값이며 이후 DB 정책이 우선한다. 일반 조회의 switch/limit=0은
별도로 활성화된 MISP 관리/즉시 조치 자동화를 끄지 않는다. 즉시 조치 자동화가 켜지면 일반
top-N 상한 대신 전체 C2 후보가 조회 대상이다. 조회는 worker 수와 전역 in-flight queue capacity가 제한된 executor에서
실행되므로 외부 서비스 실패, timeout, backlog가 분석 작업의 `COMPLETED` 전이를 막지 않는다.
용량을 초과한 조회는 민감한 내부 정보 없이 `FAILED` resource로 기록된다.

Candidate의 `threat_intelligence`는 최신 조회 resource이며 detector 결과와 분리된다.

- `origin`: `AUTO` 또는 `MANUAL`
- `status`: `PENDING`, `COMPLETED`, `PARTIAL`, `FAILED`
- `providers`: `virustotal`, `abuseipdb`, `misp`의 공급자별 상태와 정규화 결과
- `summary`: VirusTotal 통계, AbuseIPDB confidence, MISP 검색 응답 최대 100건 내 attribute/event 개수
- `fetched_at`: 조회 시작 또는 완료 시각

Candidate 목록 endpoint인 `GET /api/v1/candidates`와
`GET /api/v1/analysis-jobs/{job_id}/candidates`는 기존 `threat_intelligence`와 함께 목록용
`ti_assessment` projection을 반환한다. UI 목록은 다음 compact projection만 표시한다.

- `status`: `NOT_CHECKED`, `PENDING`, `COMPLETED`, `PARTIAL`, `FAILED`
- `signal`: `UNKNOWN`, `INCOMPLETE`, `NO_SIGNAL`, `POSITIVE`
- `configured_providers`, `successful_providers`, `positive_providers`: provider coverage
- `virustotal_malicious`, `virustotal_suspicious`, `abuse_confidence_score`,
  `misp_event_count`: 목록 triage용 핵심 수치
- `fetched_at`: 최신 조회 시각

두 Candidate 목록 endpoint 모두 `ti_filter=POSITIVE|MISP_MATCH|INCOMPLETE`를 지원한다.
`sort=-ti_priority`는 MISP event 일치, 양성 provider 수, VirusTotal 악성/의심 수,
AbuseIPDB confidence, detector score, 최근 관측 순서의 설명 가능한 tuple로 정렬하고,
완전 동률이면 Candidate ID 오름차순으로 고정한다.
별도의 합산 위험 점수를 생성하거나 detector `score`를 변경하지 않는다. 기존 `score` 정렬은
문자열이 아니라 숫자값으로 수행한다.

`NO_SIGNAL`은 조회가 완료됐지만 알려진 외부 신호가 없다는 뜻이며 안전 또는 benign 판정이
아니다. `INCOMPLETE`, `PENDING`, `PARTIAL`, `FAILED`는 낮은 위험이 아니라 정보 부족이다.
전체 provider 응답과 오류 문맥은 API 호환성을 위해 목록과 Candidate 상세 endpoint의
`threat_intelligence`에 유지되지만, UI에서는 Candidate 상세에서만 펼쳐 표시한다.

`POST /api/v1/candidates/{candidate_id}/threat-intelligence/lookups`는 구성된 모든 공급자를
다시 조회해 `origin=MANUAL`인 새 resource를 저장한다. 일부 공급자가 실패하면 성공 결과를
버리지 않고 `PARTIAL`로 반환한다. 모든 연동이 비활성화된 경우 503
`THREAT_INTELLIGENCE_NOT_CONFIGURED`를 반환한다.

기본 설정에서 외부 TI는 보조 근거이며 자동 Confirm하지 않는다. 수동 verdict/MISP API는
기존 RBAC와 명시적 동작을 요구한다. ADMIN이 별도 MISP 자동화를 켜면 관리 Event에는
미판정 후보도 등록할 수 있고, 즉시 조치 조건 및 Event 등록 성공 뒤에는 자동
`CONFIRMED_C2`와 `PENDING` 후속 조치가 기록된다. 실제 차단을 실행하는 것은 아니다.
정책의 기본값·중지 방법은 [배포 가이드](deployment.md)의 Candidate 외부 검증 절을 참조한다.

C2Hunter Controller는 REST API를 제공하며, OpenAPI spec은 `http://localhost:8000/openapi.json` 또는 Swagger UI `http://localhost:8000/docs`에서 확인할 수 있다.

## 인증

기본 배포는 named-account cookie 세션을 사용한다. 외부 자동화는 허용된 API에서 아래의
정적 Bearer token을 사용할 수 있다. 계정·세션·감사 관리 등 named-session 전용 API에는
정적 ADMIN token으로도 접근할 수 없다. Cookie 요청의 변경 작업 및 일부 외부 조회는
정확한 Origin과 `X-CSRF-Token`이 필요하며, cookie와 Bearer를 한 요청에 섞으면 거부된다.
초기 계정 설정, 역할별 권한과 세션 정책은 [인증 가이드](authentication.md)를 참조한다.
Sensor 전용 경로는 별도의 `X-Sensor-Token`을 사용하고 health 등 일부 경로는 공개다.

정적 token은 SHA-256 digest 형태로 환경 설정에 등록한다.

```bash
# 토큰 생성 및 digest 계산
TOKEN="$(openssl rand -base64 32)"
printf '%s' "$TOKEN" | sha256sum
```

| 역할 | 권한 | 환경 변수 |
|------|------|-----------|
| `VIEWER` | 읽기 전용 | `C2HUNTER_VIEWER_TOKEN_SHA256` |
| `ANALYST` | 분석/수정/생성 | `C2HUNTER_ANALYST_TOKEN_SHA256` |
| `ADMIN` | 전역 관리 + sensor/detector 설정 | `C2HUNTER_ADMIN_TOKEN_SHA256` |

```http
GET /api/v1/candidates HTTP/1.1
Authorization: Bearer <YOUR_TOKEN>
```

### 개발 모드

`POST /api/v1/auth/dev-login`은 legacy 개발용 메모리 Bearer 발급 경로다.
`development` 또는 `test` 환경에서 `C2HUNTER_DEV_LOGIN_ENABLED=true`와
`C2HUNTER_ACCOUNT_AUTH_ENABLED=false`를 명시한 경우에만 사용할 수 있다.
기본 named-account 모드 및 production에서는 사용할 수 없다.

---

## API 엔드포인트 인벤토리

아래는 주요 분석·센서 API의 요약이다. 계정 API는 [authentication.md](authentication.md),
AI API는 [ai-c2-analysis-api.md](ai-c2-analysis-api.md),
[ai-investigations.md](ai-investigations.md), [ai-job-investigations.md](ai-job-investigations.md)를
참조한다. 전체 mounted route와 요청 schema는 해당 서버의 OpenAPI를 확인한다.

### Health check

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/health` | 200 | 서버 상태 확인 |
| `GET` | `/api/v1/ready` | 200/503 | 저장소·queue 준비 상태; PostgreSQL 구성은 PostgreSQL, 객체 저장소, ClickHouse, Redis 확인 |
| `GET` | `/api/v1/metrics` | 200 | Prometheus metrics |

### 대시보드 (Dashboard)

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/dashboard` | 200 | 전체 운영 지점 요약 |

#### 응답 구조: GET /api/v1/dashboard

```jsonc
{
  "fleet": {                     // Fleet 상태
    "total": 5,                 // 총 sensor 수
    "online": 4,                // 온라인 수
    "offline": 1,               // 오프라인 수
    "degraded": 0               // 성능 저하 수
  },
  "analyses": {                 // 분석 작업 요약
    "active": 2,               // 진행 중
    "total": 15,               // 전체
    "completed_24h": 3,        // 24시간 완료
    "failed_24h": 0,           // 24시간 실패
    "partially_completed_24h": 1,
    "pipeline_stages": {       // 파이프라인 단계별 카운트
      "ANALYZING": 1,
      "CAPTURING": 1
    }
  },
  "candidates": {               // C2 threat 후보 요약
    "total": 8,
    "communication_status": 2,  // C2 지표와 분리된 운영 통신 상태
    "critical": 1,
    "high": 3,
    "medium": 2,
    "low": 2,
    "new_24h": 3,
    "needs_review": 2,
    "in_review": 1,
    "action_required": 1
  },
  "candidate_trend": [          // C2 threat 시간대별 트렌드 (24시간)
    {"hour": "2026-08-01T14:00:00Z", "count": 1},
    {"hour": "2026-08-01T15:00:00Z", "count": 3}
  ],
  "priority_candidates": [...], // 분석/조치 필요 상태의 최근 관측 후보 (max 5)
  "recent_analyses": [...],     // 최근 분석 (max 5)
  "sensor_quality": [...],      // sensor 품질 상태 (max 5)
  "attention": [...],           // 주목 필요 항목 (max 8)
  "generated_at": "2026-08-02T14:30:00Z"
}
```

`candidates.total`, severity, workflow, `candidate_trend`, `priority_candidates`는 C2 threat 후보만
집계한다. `COMMUNICATION_STATUS`는 `candidates.communication_status`로 별도 반환하며 자동 TI
enrichment와 MISP management registration에서 제외한다.

---

### 센서 관리 (Sensors)

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/sensors` | 200 | 모든 sensor 목록 |
| `GET` | `/api/v1/sensors/{sensor_id}` | 200 | Sensor 상세 정보 |
| `POST` | `/api/v1/sensor-groups` | 201 | Sensor group 생성 |
| `GET` | `/api/v1/sensor-groups` | 200 | 모든 sensor group 목록 |

#### 응답 필드 (Sensor object)

```jsonc
{
  "sensor_id": "...",           // 등록된 sensor 식별자
  "name": "...",               // 표시명
  "reported_status": "ONLINE", // sensor가 보고한 상태
  "derived_status": "ONLINE",  // Controller가 계산한 상태
  "last_heartbeat_at": "...",   // 마지막 heartbeat 시각
  "received_packets": 0,        // 수신 패킷 수
  "dropped_packets": 0,         // 드롭 패킷 수
  "clock_offset_ms": 0.0        // Controller와 sensor 시각 차이
}
```

### 센서 Enrollment & Registration (외부 Sensor Agent용)

Enrollment 생성·목록·상세·취소, 설정 변경, credential 교체·폐기는 ADMIN 권한이 필요하다.
Claim은 URL의 한 번용 enrollment token으로 인증한다. 등록과 agent-config는 claim에서
발급된 `X-Sensor-Token`을 사용한다. 사람용 설정 조회는 VIEWER 이상이다.

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `POST` | `/api/v1/sensor-enrollments` | 201 | One-time enrollment 토큰 생성 |
| `GET` | `/api/v1/sensor-enrollments` | 200 | Enrollment 목록 조회 |
| `GET` | `/api/v1/sensor-enrollments/{id}` | 200 | Enrollment 상세 조회 |
| `DELETE` | `/api/v1/sensor-enrollments/{id}` | 200 | 취소된 Enrollment 반환 |
| `POST` | `/api/v1/sensor-enrollments/{token}/claim` | 201 | Agent가 토큰 claim → 장기 credential 발급 |
| `POST` | `/api/v1/sensors/register` | 201 | Sensor agent 등록 (claim 후) |
| `GET` | `/api/v1/sensors/{sensor_id}/configuration` | 200 | Sensor 설정 조회 (CAPTURE 소스 + 내부 네트워크 등) |
| `PUT` | `/api/v1/sensors/{sensor_id}/configuration` | 200 | Sensor 설정 업데이트 (버전 충돌 체크) |
| `GET` | `/api/v1/sensors/{sensor_id}/agent-config` | 200 | Agent용 설정 폴링 응답 (`X-Sensor-Token` header 필요) |
| `POST` | `/api/v1/sensors/{sensor_id}/credentials/rotate` | 200 | Sensor credential 교체 |
| `POST` | `/api/v1/sensors/{sensor_id}/revoke` | 200 | Sensor 자격 증명 무효화 결과 반환 |

#### Agent 데이터 전송 (Sensor 내장 에이전트 전용)

Heartbeat·flow batch·PCAP segment 업로드는 `X-Sensor-Token`으로 인증한다.
아래 `sensor-pcaps` 목록·다운로드는 사람/자동화용 API이며 VIEWER 이상의 cookie/Bearer 인증을 사용한다.

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `POST` | `/api/v1/sensors/{sensor_id}/heartbeat` | 200 | Heartbeat 보고 |
| `POST` | `/api/v1/sensors/{sensor_id}/flow-batches` | 202 | Flow batch 업로드 |
| `PUT` | `/api/v1/sensors/{sensor_id}/pcap-segments/{segment_id}` | 201 | PCAP 세그먼트 업로드 |
| `GET` | `/api/v1/sensor-pcaps` | 200 | 업로드된 PCAP 목록 |
| `GET` | `/api/v1/sensor-pcaps/{segment_id}/download` | 200 | 개별 PCAP 다운로드 |

Flow batch의 `tcp_flags`는 FIN/SYN/RST/ACK 등의 uint64 count와 `rst_ratio`,
`syn_ack_ratio`의 finite non-negative floating-point 값을 구분해 보존한다. Count field의 fractional
값은 validation error로 거부한다.

#### LIVE 전송 확인 (선택 협상)

센서는 `agent-config`에서 `X-C2Hunter-Delivery: flow-batch-custody-v1`을 보낸다.
서버가 작업별 `capture_id`와 `delivery_version`을 돌려준 경우에만 이 규약을 사용한다.
협상 응답의 `capture_scopes`는 `capture_id`별로 `directions`와 `protocols` 허용 목록을 제공한다.
작업 요청의 빈 선택은 전체를 의미하지만, 센서에 전달된 목록이 비어 있으면 해당 조건에 맞는 패킷이 없다.
센서는 집계 전에 두 조건을 모두 확인하고 서버는 분석 범위를 확정할 때 다시 검사한다.
협상 후 `open`이 오지 않아도 일반 시간창 데이터로 대신 채우지 않는다.
선택적인 C2 관측을 지원하는 센서는 위 전달 헤더에 `X-C2Hunter-Observation: c2-observation-v1`과
`X-C2Hunter-Observation-Boot: <현재 boot_id>`를 추가한다. 응답에서 `observation_grants`의
해당 `capture_id` 항목을 받은 경우에만 이 부팅에서 새로 여는 스트림에 `c2_observation`을
보낼 수 있다. 항목은 `version`, `rows`, `bytes`이며 한도는 센서별로 할당한 총량이다.
설정 재조회는 한도 초기화가 아니다. 항목이 없으면 기존 방식으로 수집한다. 기존 `capture_jobs`,
`capture_scopes` 구조와 `open`, `end`는 바뀌지 않는다. 일반 배치나 인라인 작업 생성 요청에
이 필드를 넣지 않는다. 전송하는 값은 `docs/data-model.md`의 `AGGREGATE` 문자열이다.
센서는 배치 업로드 시 리디렉션을 따르지 않는다. Controller의 최종 주소를 설정해야 한다.
모든 전송은 기존 인증을 거치는 `flow-batches` POST이며 제어 헤더와 배치 해시 헤더는 함께 보낼 수 없다.

- `X-C2Hunter-Flow-Control: open`: `version`, `capture_id`, `boot_id`, `stream_epoch`, `interface`,
  `config_version`, `started_at`을 보낸다. 세 ID는 소문자 UUID이며 시각은 UTC로 기록한다.
- `X-C2Hunter-Flow-Wire-SHA256`: 전송한 JSON 원문 전체의 SHA-256 소문자 hex다.
  `batch_id`와 `records` 외에 `delivery`에 버전, 세 ID와 1부터 시작하는 `sequence`를 보낸다.
  202 응답은 `accepted` 또는 `duplicate` 하나만 참이며 `batch_id`, `record_count`,
  `custody.version`, `custody.wire_sha256`이 모두 일치해야 한다. 응답이 없으면 동일한 원문으로 재전송한다.
  서버의 정상 응답은 202다. Go 센서는 배치의 경우 다른 2xx라도 위 검증을 모두 통과한 ACK만
  인정하며, `open`과 `end` 제어 응답은 202만 인정한다. 503 `DELIVERY_PENDING`은 저장 여부를
  확인하지 못했다는 뜻이다. 409 `DELIVERY_CONFLICT`는 ACK가 아니며 작업 상태 변경도 포함한다.
- `X-C2Hunter-Flow-Control: end`: 버전, 세 ID 외에 `final_sequence`(빈 스트림은 0), `ended_at`,
  `stop_reason`, `kernel_drops`, `pcap_drops`, `queue_losses`, `spool_losses`를 보낸다.
  확인할 수 없는 카운터는 `null`이다. 제어 본문은 4 KiB 이하이고 202는 선언 수신만 뜻한다.
  충돌은 409, 형식·원문 해시 오류는 422, 본문 한도 초과는 413이다. 구형 요청에는 기존 ACK를 반환한다.

#### Enrollment 토큰 생성 (예시)

```http
# 1. 한 번용 enrollment 토큰 요청
POST /api/v1/sensor-enrollments
Authorization: Bearer <ADMIN_TOKEN>
Content-Type: application/json

{
  "name": "server-alpha",
  "expires_in_seconds": 3600,
  "capture_sources": [
    {"interface": "ens2f0", "direction": "OUTBOUND", "bpf_filter": "", "enabled": true, "store_pcap": false}
  ],
  "internal_networks": ["10.0.0.0/8"]
}

# 응답에는 enrollment_id, enrollment_token, install_command, expires_at이 포함된다.

# 2. Agent side에서 토큰으로 long-lived credential claim
POST /api/v1/sensor-enrollments/<TOKEN>/claim
Content-Type: application/json

{
    "hostname": "server-alpha",
    "agent_version": "dev",
    "os_version": "Linux",
    "kernel_version": "6.8.0",
    "capabilities": ["AF_PACKET"],
    "discovered_interfaces": [{"name": "ens2f0"}]
}

# 응답: {"agent_token": "<LONG_LIVED_TOKEN>", ...}

# 3. Agent가 token으로 register
POST /api/v1/sensors/register
X-Sensor-Token: <LONG_LIVED_TOKEN>
Content-Type: application/json

{
  "sensor_id": "REPLACE_WITH_CLAIMED_SENSOR_ID",
  "name": "server-alpha",
  "hostname": "server-alpha",
  "agent_version": "dev",
  "os_version": "Linux",
  "kernel_version": "6.8.0",
  "interfaces": [{"name": "ens2f0", "direction": "OUTBOUND"}],
  "capabilities": ["AF_PACKET"],
  "current_time": "2026-12-12T00:00:00Z",
  "available_disk_bytes": 1073741824,
  "received_packets": 0,
  "dropped_packets": 0
}
```

`sensor_id`는 claim 응답값, `current_time`은 실제 보고 시각으로 바꾼다.

**참고**: Sensor agent는 HTTP `X-Sensor-Token` header를 통해 인증하며 Bearer token으로는 접근하지 않는다.

---

### 분석 작업 (Analysis Jobs)

#### 분석 시작: 센서 기반 capture

```http
POST /api/v1/analysis-jobs HTTP/1.1
Authorization: Bearer <TOKEN>
Content-Type: application/json
```

**Request body (`AnalysisJobCreate`)**:

```jsonc
{
  "name": "Live C2 review",
  "idempotency_key": "live-review-unique-key",
  "mode": "LIVE",              // 센서 실시간 분석
  "sensor_ids": ["sensor-1"],  // 실제 등록된 sensor ID로 교체
  "start_time": "2026-12-12T00:00:00Z",
  "end_time": "2026-12-12T00:10:00Z",
  "internal_networks": ["10.0.0.0/8"],
  "capture": {
    "directions": ["OUTBOUND"],
    "bpf_filter": "",
    "max_packets": 500000,
    "duration_seconds": 600,
    "store_pcap": false
  },
  "analysis": {
    "module": "c2",
    "minimum_candidate_score": 20,   // 최소 후보 점수
    "minimum_distinct_clients": 3,   // 최소 distinct client 수
    "periodicity_min_samples": 5,    // 주기성 검출 최소 샘플
    "tcp_syn_retry_detection_enabled": true,
    "tcp_syn_retry_min_intervals": 3,
    "tcp_syn_retry_min_interval_ms": 500,
    "tcp_syn_retry_max_interval_ms": 120000,
    "detector_weights": {       // 탐지기 가중치 (선택)
      "common_destination": 1.0,
      "periodic_beacon": 2.0
    },
    "ml_anomaly_enabled": false,
    "ml_anomaly_min_population": 30,
    "ml_anomaly_z_threshold": 3.5
  }
}
```

시각은 실제 조사 구간으로 바꾸고 `end_time > start_time`을 유지한다.
`capture`와 `analysis`는 별도 객체이며 알 수 없는 필드는 거부한다.
LIVE의 `capture.directions`는 센서가 붙인 방향 이름을 그대로 비교한다. 예를 들어 인터페이스가
`BIDIRECTIONAL`로 설정되면 위의 `OUTBOUND` 조건에는 맞지 않는다. `INBOUND`와 `OUTBOUND`를
함께 골라도 `BIDIRECTIONAL`이나 `UNKNOWN`을 포함하지 않는다. 모든 방향을 허용하려면 네 값을
모두 지정하거나 요청에서 `directions`를 생략한다. 방향과 프로토콜 조건은 동시에 적용된다.
API에서 빈 방향 배열도 전체를 의미한다. Web의 LIVE 양식은 기본으로 네 방향을 모두 선택하고,
사용자가 모두 해제하면 의도하지 않은 전체 수집을 막기 위해 제출을 차단한다.
**응답**: `201`과 작업 객체를 반환한다. 일반 배포의 LIVE는 센서 capture를 시작하고,
그 밖의 분석은 queue에 제출한다. `flow_records` 직접 입력은 기본적으로 test 환경에서만
허용되며 비활성화 상태에서는 `409 INLINE_FLOWS_DISABLED`다.

#### PCAP 파일 업로드 분석

Web UI와 신규 client는 작업을 먼저 만들고 원본을 별도 업로드한다. 첫 응답에서 job ID를
확보하므로 업로드·파싱·queue 대기·실행 상태를 `GET /api/v1/analysis-jobs/{job_id}`로
조회할 수 있다.

```http
POST /api/v1/pcap-analysis-jobs/initiate HTTP/1.1
Authorization: Bearer ***
Content-Type: application/json

{
  "name": "MyPCAP",
  "filename": "test.pcap",
  "description": "case context",
  "idempotency_key": "case-123-upload-1",
  "analysis_module": "c2",
  "internal_networks": ["10.0.0.0/8"],
  "analysis": {"module": "c2", "minimum_candidate_score": 20}
}
```

```http
PUT /api/v1/pcap-analysis-jobs/{job_id}/capture HTTP/1.1
Authorization: Bearer ***
Content-Type: application/vnd.tcpdump.pcap

<raw PCAP data>
```

원본이 immutable storage에 저장되고 preparation intent가 job metadata에 반영된 뒤 두 번째
요청은 `202 Accepted`와 `processing.phase=UPLOAD_STORED`를 반환한다. 이후 phase는
`PARSING → ANALYSIS_QUEUED → ANALYSIS_RUNNING → COMPLETED|FAILED|CANCELLED`로 진행한다.
내부 queue 조정과 worker 선점 단계는 각각 `PARSING`, `ANALYSIS_QUEUED`로 투영된다. 준비된
flow는 queue 공개 전에 durable storage에 commit되며, 준비 lease는 처리 중 주기적으로 갱신된다.
`C2HUNTER_PCAP_PREPARATION_LEASE_SECONDS`,
`C2HUNTER_PCAP_PREPARATION_LEASE_RENEW_SECONDS`,
`C2HUNTER_PCAP_PREPARATION_MAX_ATTEMPTS`로 조정할 수 있다.
브라우저 전송률 100%는 서버 저장 완료가 아니므로 UI는 이 구간을 “전송 완료 · 서버 저장
확인 중”으로 표시한다.

기존 raw binary `POST /api/v1/pcap-analysis-jobs?...`는 호환 경로로 유지된다. 아래 query
parameter는 이 legacy 경로에만 적용된다.
동일 키로 기존 작업을 재검증하는 도중 그 작업이 삭제되거나 다른 작업으로 교체되면
새 작업을 생성하지 않는다. 기존 요청 조건의 충돌 검사를 먼저 적용하며, 원래 작업이
더 이상 해당 키의 소유자가 아니면 409 `PCAP_REPLAY_CONFLICT`를 반환한다.

**Legacy query parameters**:

| 파라미터 | 기본값 | 설명 |
|---------|--------|------|
| `name` | *(필수)* | 분석 표시명 |
| `filename` | *(필수)* | 파일명 |
| `analysis_module` | `c2` | `c2`, `network_anomaly`, `ddos_attack` |
| `internal_networks` | `10.0.0.0/8` | 내부 네트워크 CIDR 목록 (쉼표 분리) |
| `description` | `""` | 설명 |
| `idempotency_key` | - | 동일 키 재전송 방지 |
| `minimum_candidate_score` | `0` | 후보 점수 임계 (0-100) |
| `minimum_distinct_clients` | `3` | 최소 distinct client 수 |
| `detector_weights` | - | JSON 문자열 형태의 가중치 |
| `ml_anomaly_enabled` | `false` | ML 이상탐지 활성화 |
| `ddos_min_source_count` | `20` | DDoS 분산 source 최소값 |
| `ddos_min_packet_count` | `1000` | DDoS 최소 packet 수 |
| `ddos_min_packets_per_second` | `100` | DDoS 최소 PPS |
| `ddos_min_bits_per_second` | `1000000` | DDoS 최소 bps |
| `ddos_bucket_seconds` | `1` | packet evidence peak bucket 크기(초) |
| `ddos_min_duration_seconds` | `3` | target 관찰 최소 지속 시간 |
| `ddos_baseline_min_buckets` | `20` | baseline 구성 최소 bucket 수 |
| `ddos_baseline_ratio` | `5.0` | baseline 대비 peak 비율 |
| `ddos_mad_z_threshold` | `6.0` | robust MAD z-score threshold |
| `ddos_protocol_share_threshold` | `0.8` | ICMP echo 형태 비율 threshold |
| `ddos_tcp_flag_share_threshold` | `0.8` | TCP flag 형태 비율 threshold |
| `ddos_response_ratio_max` | `0.2` | SYN 가설을 강화할 최대 응답 비율 |
| `ddos_reflection_port_share_threshold` | `0.6` | 알려진 reflection source port packet 비율 |
| `ddos_reflection_min_average_packet_bytes` | `256` | reflection 가설 최소 평균 packet 크기 |
| `ddos_overlap_window_seconds` | `10` | multi-vector overlap 허용 구간 |

`ddos_attack` job detail은 새 분석의 `ddos-attack-report-v4` full report를 반환하며,
저장된 v1–v3 보고서는 기존 계약대로 읽는다. 목록은 compact `ddos_attack_summary`를
반환한다. DDoS job은 Candidate, TI, MISP 또는 C2 AI run을 생성하지 않는다.

Offline PCAP DDoS 분석은 별도 `pcap_attack_guidance` (`pcap-attack-guidance-v1`)를
job detail에 포함한다. 필수 top-level 키는 `version`, `job_id`, `dataset_id`, `status`,
`summary`, `candidates`, `coverage_codes`, `limitations`이다. 상태는
`REVIEW_CANDIDATES`, `NO_CANDIDATE`, `INSUFFICIENT_OBSERVATION`이며 기존 DDoS 판정과
별개의 조사 안내다. 최대 32개 후보·128 KiB, 정확한 관측 수·시각·owner 연결과 닫힌
중첩 스키마를 검증한다. 구체적인 관측 의미와 한도는 `docs/ddos-attack-analysis.md`의
업로드 PCAP 안내 절과 생성된 `controller/tests/fixtures/pcap_attack_guidance/schema.json`,
`registry.json`을 참조한다. JSON Schema만으로는 구간·패킷 보존과 시각 관계를 모두 표현하지 않는다.

목록과 배치 summary에는 상세 artifact 없이 `pcap_attack_guidance_summary`의 `status`,
`candidate_count`, `omitted_candidate_count`, `coverage_complete`만 제공한다. 과거/이전 worker의
artifact 부재는 `{"status":"UNAVAILABLE"}`이며 후보 0개와 다르다. 명시적 null·잘못된
owner·모순된 측정값은 부재로 처리하지 않는다. 잘못된 결과 조회는 `500 INVALID_PCAP_GUIDANCE`,
worker 결과 게시 실패는 `INVALID_DDOS_RESULT`와 FAILED 상태이며 해당 artifact를 게시하지 않는다.
재분석은 새 job/dataset 연결로 재계산한다. C2/network/LIVE 결과에 이 artifact를 붙이지 않는다.
업로드 parser skip, capture truncation, sensor drop/clock 품질 및 job-scoped sensor 품질 부재는
각각 closed warning code로 report coverage에 반영되며 불완전한 coverage에서는
`no_clear_attack` 또는 high-confidence 판정을 반환하지 않는다.

**업로드 제한**: `C2HUNTER_PCAP_UPLOAD_MAX_BYTES` (기본 500 MiB), `C2HUNTER_PCAP_UPLOAD_MAX_PACKETS` (기본 2,000,000)

#### 작업 관리

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/analysis-jobs` | 200 | 분석 목록 (paginated) |
| `GET` | `/api/v1/analysis-jobs/{job_id}` | 200 | 작업 상세 |
| `PATCH` | `/api/v1/analysis-jobs/{job_id}` | 200 | 제목/설명 수정 |
| `POST` | `/api/v1/analysis-jobs/{job_id}/cancel` | 200 | 작업 취소 |
| `DELETE` | `/api/v1/analysis-jobs/{job_id}` | 204 | terminal 작업 삭제 |
| `POST` | `/api/v1/analysis-jobs/{job_id}/reanalyze` | 201 | 재분석 (새 job 생성) |

완료된 LIVE 작업 상세의 `capture_delivery`는 분석에 사용한 시점에 고정된다. `status`는
`COMPLETE`, `PARTIAL`, `UNCONFIRMED` 중 하나로 분석 작업의 `status`와 구분한다.
협상된 작업의 `late_delivery.refresh_available`이 참이면 `reanalyze`에 새 `idempotency_key`와
`refresh_live_delivery: true`를 보내 새 데이터셋으로 재분석할 수 있다. 기존 데이터셋을 재사용하는
기본 재분석과 달리 늦은 검증 배치를 다시 읽으며 원본은 바꾸지 않는다. 새 증거가 없거나 확인할 수
없으면 409 `LIVE_REFRESH_UNAVAILABLE`이다. 구형 센서가 섞인 과거 작업에서 이미 버려진 패킷 수를
센서 유형별로 구분할 수 없는 경우에도 갱신을 거부한다. `traffic_selection`은 갱신과 동시에
사용하지 않고 갱신된 작업에 적용한다.
일반 재분석도 LIVE 원본이 아직 확정되지 않았거나 저장된 수집 요약과 레코드 수가 맞지 않으면
409 `REANALYSIS_SOURCE_NOT_READY`를 반환한다. 201은 작업 접수 응답이며 분석 완료를 뜻하지 않는다.
재사용할 원본의 관측 종류가 수집 경로에 맞지 않거나 보관된 행에서 다시 계산한 요약이
고정된 요약과 다르면 409 `REANALYSIS_SOURCE_INVALID`로 거절한다.

관측값이 있는 C2 작업의 완료 상세에는 `c2_observations`가 추가된다. 목록에는 포함되지 않는다.
버전은 `c2-observation-v1`이다. `rows`는 `packet` + `aggregate` + `legacy`이며, `legacy`는
버전과 무관하게 관측 필드가 없는 행 수다. 관측한 행은 `complete`, `sampled`, `unsupported`,
`limited`로 나뉜다. `payload_packets`는 수를 아는 행만 합산하고 `retained_packets`는 실제
`bursts` 표본에 포함된 패킷 수다. 첫 payload 해석 결과를 `headers`, `incomplete`, `opaque`로
구분한다. `headers`는 `dns_queries`, `dns_responses`, `http_requests`, `http_responses`,
`tls_clients`, `tls_servers`의 합이다. 해당 수치는 선택된 데이터셋 전체 기준이며 `target_ip`나
개별 후보에 귀속되지 않는다. 필드 부재는 미관측이지 정상이나 0이 아니다. 수집 전달 상태와도 별개다.
필수 관측 요약이 누락되거나 일치하지 않는 Worker 결과, 관측 전용 필드를 후보 안에 포함한
결과는 `INVALID_C2_RESULT`로 실패한다. 개별 후보로 관측 정보를 복사하지 않는다.

`late_delivery`는 작업 상세를 읽을 때 확인한다. 목록에 이 값이 없다고 해서 늦게 도착한 배치가
없다는 뜻은 아니다. `HISTORICAL`의 일반 시간창 조회는 협상된 LIVE 작업별 배치를 합산하지 않는다.
같은 센서와 시간대를 지정해도 결과가 비어 있을 수 있으므로 특정 작업에는 `reanalyze`를 사용한다.

**Query**: `GET /api/v1/analysis-jobs?status=COMPLETED&source_type=PCAP_UPLOAD&page=1&page_size=50&view=history`

`view`를 생략하거나 `default`로 지정하면 기존 목록 응답을 유지한다. `history`는 이력 화면용으로
센서 ID 목록 대신 `sensor_count`를 반환하고, 분석 결과는 요약과 경고, 제공된 경우 후보 생략 수와
분석 범위 제한을 포함한다. 상세 보고서는 `GET /api/v1/analysis-jobs/{job_id}`로 조회한다.
두 보기의 검색·정렬·페이지 기준과 `total`은 같다. 그 외의 `view` 값은 422로 거부한다.

#### Flow 조회

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/analysis-jobs/{job_id}/flows` | 200 | Flow 목록 (Paginated) |
| `GET` | `/api/v1/analysis-jobs/{job_id}/flows/{flow_id}/payload-preview` | 200 | Payload 미리보기 (max 256 bytes) |

**Flow 응답 필드**:

```jsonc
{
  "flow_id": "...",            // deterministic hash
  "source_ip": "192.168.0.10",
  "destination_ip": "203.0.113.50",
  "protocol": "TCP",           // L4 프로토콜
  "source_port": 54321,
  "destination_port": 8443,
  "packet_count": 150,
  "total_bytes": 25600,
  "timestamp": "2026-12-12T00:00:00Z",
  "direction": "OUTBOUND",     // 방향
  "payload_hash": "...",       // payload SHA-256 (관측된 경우)
  "payload_entropy": 5.2,      // Shannon entropy
  "external_ip": "203.0.113.50",
  "internal_ip": "192.168.0.10",
  "service_port": 8443,
  "has_payload": true,
  "current_label": null        // 최신 라벨; 전체 이력은 flow-labels API
}
```

`current_label`은 시간대 오프셋을 반영한 실제 시각 기준으로 정한다. 같은 최신 시각의 판정이
엇갈리거나 이력 중 시각을 해석할 수 없는 판정이 있으면 `current_label`은 `null`이고
`current_label_unresolved: true`가 추가된다. 판정 이력이 없을 때는 이 표시가 없다.

**Flow 필터**: `?direction=OUTBOUND&protocol=TCP&candidate_ip=203.0.113.50&destination_port=8443&page_size=100`

`source_port`/`destination_port`는 개별 포트이며 범위 문자열을 받지 않는다.
`include_filter`/`exclude_filter`는 JSON group을 반복 query parameter로 전달한다.
일반 조회는 보존 원본을 대상으로 하며 `analysis_scope=true`는 분석의 target-IP 범위를 적용한다.
그룹 조건과 텍스트 재사용은 [flow-filter-reuse.md](flow-filter-reuse.md)를 참조한다.

---

### 수동 조사 목록

인증된 ANALYST 이상 전용이다. 완료된 C2 작업 하나에서 AI가 꺼져 있어도 사용할 수 있다.
화면을 여는 것만으로 계산하지 않는다. POST와 GET 모두 본문 없이 호출한다.

| 경로 | 동작 |
|---|---|
| `POST /api/v1/analysis-jobs/{job_id}/discovery-queue` | 최초 수동 검토를 저장하고 첫 페이지 반환. 이미 저장한 작업은 다시 계산하지 않는다. |
| `GET /api/v1/analysis-jobs/{job_id}/discovery-queue?page=1` | 저장 결과 조회. `page`는 1~13, 기본 1, 페이지당 20행이다. |

200 응답은 `manual-review-v1`, 64 KiB 이내다. `total`은 행동 또는 로컬 지표가 있는 조사 대상 수로
`selected_count + omitted_count`와 같다. `BUDGET_LIMIT` 행도 페이지로 접근할 수 있다. `arms`의
비교별 전체 수(`pool`)에는 규칙 단독 대상도 포함되므로 `total`과 다를 수 있다. `snapshot.state`는
최초 검토 시각(`reviewed_at`) 기준 `READY`, `MISSING`, `FUTURE`, `EXPIRED`다. `warnings`는 작업
전체의 관측 한계다. 외부 조회와 과거 작업 비교를 하지 않으며 어떤 결과도 자동 조치를 뜻하지 않는다.
`snapshot.outside_count`는 `READY`일 때만 기간 밖 관측 행 수다. 그 외에는 매칭을 하지 않았으며
응답의 0은 측정값이 아니다. 지표가 일치한 IP 수는 기간 안의 관측 행 수를 넘을 수 없다.
`observation_count`는 검토에 허용된 행 수이고 `excluded_peers`는 허용된 행이 하나도 남지 않은
외부 IP 수다. 제외된 IP도 원본 입력 한도에 포함된다. `SOURCE_PARTIAL` 또는
`CAPTURE_CLOCK_UNCERTAINTY`이면 `timing`은 거짓이다. `PCAP_ORIGINAL_UNAVAILABLE`이면
이름·인증서는 일치 근거에서 제외되지만 IP 일치는 가능하다.
`INSUFFICIENT_STREAM_SAMPLES`는 필요한 송신 행 수를 채우지 못한 별도 스트림이 있다는 뜻이다.
행동 후보가 있는 경우 그 스트림의 행을 행동 비교에 필요한 최소 송신 행 수에 중복 포함하지 않는다.
수신 인증서도 송신 표본으로 세지 않는다. `COMMON_SERVICES_EXCLUDED`에 해당하는 행은 IP가
일치할 수 있지만 도메인·인증서 일치에는 별도의 행이 필요하다. `TRUSTED_PEERS_EXCLUDED`가
있으면 `excluded_peers`는 최소 1이다. 다른 이유로도 IP가 제외될 수 있다.
`SUPPRESSED_CONTROL_OR_RETRY_ROWS`는 원본 중 적어도 한 행이 빠졌다는 뜻이다. 이때 허용된
관측 행은 8,192개 미만이고, 관측과 제외 IP 수가 모두 0일 수 없다. 같은 IP의 다른 행이
남아 있다면 제외 IP 수는 0일 수 있다.
`timing`은 지표 승인 기간 밖의 행동 관측도 반영할 수 있다. 예를 들어 `READY`에서 승인과
검토 시각이 같아도 서로 다른 시각의 표본을 기간 밖에서 확보했다면 주기 근거가 가능하다.
반대로 이때 `outside_count`가 0이면 모든 관측이 한 시각에 몰리므로 주기 근거가 될 수 없다.
행동 후보가 없어도 시각 표본을 확보했다는 사실은 남는다. 예를 들어 승인과 검토 시각이 같고
패킷 스트림 하나에 서로 다른 송신 시각이 8개라면 그중 최소 7행이 기간 밖에 있다.
이런 스트림이 8개 필요한 비교 집단이라면 `outside_count`는 최소 56이다. 집계 스트림이나
시각 표본이 부족한 스트림만으로 설명되는 경우에는 이 하한을 적용하지 않는다.
주기 표본과 집계 스트림의 표본을 중복해서 세지 않는다. 예를 들어 승인과 검토 시각이 같고
주기 비교에 쓰인 IP 8개가 각각 서로 다른 도메인 2개와 일치한다고 하자. IP별로 서로 다른
송신 시각 8개에서 한 행씩 고르면, 그중 최대 한 행만 도메인 일치에 쓸 수 있다.
한 IP의 별도 집계 스트림 8행에 두 번째 도메인이 있어도, 다른 7개 IP에는 각각 한 행이
더 필요하다. 이 경우 최소 관측 수는 79행이다(주기 64행, 집계 8행, 나머지 7행).
다른 예로, 행동 후보가 9개이고 그중 8개에 주기 근거가 있으며 집계 스트림도 있다면
최소 80행이 필요하다. 패킷 스트림에서 9개가 모두 선정되고 집계 스트림은 하나뿐이라면
패킷 72행과 집계 8행이 필요하며 `INSUFFICIENT_SERVICE_COHORT`가 표시된다.
전체 관측 수와 `outside_count`는 같은 집단 구성으로 설명할 수 있어야 한다. 예를 들어
`READY`에서 승인과 검토 시각이 같고 행동 후보 9개 중 1개에 주기 근거가 있다고 하자.
`AGGREGATED_FLOW_TIMING_UNAVAILABLE`, `INSUFFICIENT_SERVICE_COHORT`,
`INSUFFICIENT_FEATURE_COHORT`가 모두 있고 `INSUFFICIENT_DISTINCT_TIMESTAMPS`는 없다면
집계 집단이 비교 기준에 미달할 때는 후보 9개 모두 패킷에서 나와야 한다. 이때 전체 최소
80행 중 기간 밖 관측이 최소 63행이어야 한다. 집계 집단도 비교 기준을 충족한다면 패킷
64행과 집계 64행에 별도의 소규모 서비스 8행이 더 필요하다. 이때는 전체 최소 136행,
기간 밖 최소 56행이다. 따라서 전체 135행에 기간 밖 62행인 조합은 어느 쪽에도 맞지 않는다.
반대로 `AGGREGATED_FLOW_TIMING_UNAVAILABLE`이 있고 `INSUFFICIENT_SERVICE_COHORT`가 없다면
집계 스트림의 비교 집단에도 서로 다른 외부 IP가
8개 이상 있다. 이 집단에서는 주기를 비교할 수 없어 `INSUFFICIENT_FEATURE_COHORT`가 표시된다.
주기 근거까지 있다면 집계 쪽에서 선정된 후보가 없어도 최소 128행이 필요하다. 같은 IP가 양쪽에
속할 수 있지만, 각각의 비교 집단에 필요한 송신 64행은 서로 겹칠 수 없다.
두 집단이 모두 필요하면 한 IP의 반복 관측으로 다른 IP 자리를 채울 수 없다. 예를 들어
한 IP에서 도메인 17개가 일치하면 그 IP에 최소 17행, 두 집단의 나머지 IP에 각각 56행이
필요하다. 따라서 최소 관측 수는 128행이 아니라 129행이다.
`CAPTURE_CLOCK_UNOBSERVED`와 `INSUFFICIENT_DISTINCT_TIMESTAMPS`도 비교 대상 스트림에서 나온다.
서비스 표본 부족 경고 없이 시각 부족 경고만 있고 특성별 비교 집단이 충분하다면, 시각이 부족한
스트림 외에 주기를 비교할 스트림이 8개 이상 필요하다. 행동 후보가 없어도 마찬가지다.
이는 필요한 행 수의 하한이며, 그 수만 채우면 모든 근거가 성립한다는 뜻은 아니다.
`items`는 선정 그룹을 먼저, 예산 밖 그룹을 다음에 반환한다. 각 그룹 안에서는 양쪽 근거가 있는
대상, 지표만 있는 대상, 행동만 있는 대상 순이며 동률이면 행동 점수 내림차순, 표준 IP 문자열
오름차순이다. `DISCOVERY_RESERVED`는 규칙 후보와 겹치지 않는 대상 중 최대 두 건이다.
비교 목록과 항목은 같은 IP 표기를 사용한다. IPv4가 매핑된 IPv6 주소(예: `::ffff:192.0.2.44`)는
IPv4 주소(`192.0.2.44`)와 별개의 대상으로 표시한다.
화면은 받은 페이지의 순서와 전체 수치로 확인할 수 있는 모순을 검사한다. 예를 들어 비교 목록에
나온 IP가 아직 보이지 않고 남은 자리가 지표 단독 대상뿐이면 그 IP가 해당 위치에 문자열 순서대로
들어갈 수 있어야 한다. 행동 비교에서 앞자리를 예약한 대상은 남은 표시 위치와 예약 순서를
동시에 만족하는 점수가 가능해야 한다. 이미 표시한 IP로 다른 페이지의 빈자리를 채울 수 없다.
앞뒤 페이지에서 양쪽 근거를 가진 대상의 행동 점수가 같다면, 그 사이에 들어갈 같은 등급의
대상도 같은 점수여야 하고 표준 IP 문자열 순서까지 맞아야 한다. 화면은 점수를 추정해 표시하지 않는다.
표시하지 않은 대상도 각자 다른 IP여야 한다. 예를 들어 같은 그룹의 지표 단독 대상 `192.0.2.180`과
`192.0.2.181` 사이에 다른 표준 IP 문자열이 들어갈 수 없으므로 그 사이에 한 페이지가
빠진 응답은 함께 표시할 수 없다. 행동 비교에서 마지막으로 예약된 대상보다 순위가 높은
신규 행동 후보가 있다면 해당 후보도 그 비교의 예약 목록에 있어야 한다.
아직 보이지 않은 규칙 후보도 규칙 비교의 선정 순서를 바꿀 수 없다. 예를 들어 마지막으로
선정된 규칙 후보가 0점인 IPv4 주소라면, 문자열 순서상 그보다 앞서는 다른 IPv4 규칙 후보는
0점이어도 동점에서 이긴다. 따라서 그 주소는 규칙 비교에서 탈락한 대상의 자리를 채울 수 없다.
IPv6는 같은 주소를 여러 방식으로 쓸 수 있어 화면의 표준 표기만으로 동점 순서를 정하지 않는다.
원래 표기를 어떻게 바꿔도 동점에서 이기는 주소는 탈락한 규칙 후보로 셀 수 없다. 반면 다른 비교에서
밀려난 규칙 선정 대상은 아직 표시되지 않았다면 그 구간에 들어갈 수 있다.
검증에 실패한 페이지는 이력에 넣지 않아 정상 응답으로 재시도할 수 있다.
보지 않은 페이지를 자동으로 요청하지 않는다.

생성 요청은 자체 속도 제한을 사용하며 처리 슬롯은 앱 인스턴스당 하나다. 404는 원본·저장 결과 부재,
409는 출처 변동·지원하지 않는 입력·동시 발행 충돌, 413은 예산 초과, 422는 요청 오류, 429는 요청 횟수
초과, 503은 처리 중이거나 설정·저장소를 사용할 수 없는 경우다. 응답 유실 시 GET으로 먼저 확인한다.
다른 목록이나 변경된 정책을 적용하려면 새 분석 작업을 사용한다.
오류는 `error.code`, `error.message`로 구분한다. 요청 ID는 `error.request_id` 또는 계정 인증
오류의 최상위 `request_id`로 확인한다. 새 검토에서 계보 한도(대상 포함 16개)를 초과하면
`413 REVIEW_LIMIT`, 원본이 유효하지 않으면 `409 REVIEW_INVALID`다. 저장 이후 원본이 달라져
대조할 수 없으면 `409 REVIEW_CONFLICT`로 거부하며 기존 검토를 덮어쓰지 않는다.

운영자는 신뢰하는 로컬 디렉터리의 일반 파일 절대 경로 `C2HUNTER_C2_REVIEW_SNAPSHOT_PATH`와
독립적으로 승인한 파일 원본 바이트의 SHA-256(소문자 64자리) `C2HUNTER_C2_REVIEW_SNAPSHOT_SHA256`을
함께 지정한다. 승인 해시는 파일 내부의 자기 선언이 아니다. 둘 다 생략하면 행동만 검토한다.
경로와 목록을 요청에 넣을 수 없다. 버전 1의 UTF-8 JSON은 아래 필드만 허용하며 중복 키, 심볼릭 링크
파일, 512 KiB 초과, 지표 2,048개 초과를 거부한다. 시각은 UTC `Z`와 선택적 소수 1~6자리다.
`revision`, `source`는 영숫자로 시작하는 ASCII 영숫자·마침표·밑줄·하이픈 1~64자다.
지표 종류는 `IP`, `DOMAIN`, `CERT_SHA256`이다. 다음은 형식 예시일 뿐 실제 승인 목록이 아니다.

```json
{"version":"local-ioc-v1","revision":"demo.1","approved_at":"2026-01-01T00:00:00Z","expires_at":"2026-02-01T00:00:00Z","indicators":[{"kind":"DOMAIN","value":"service.example.test","source":"lab"}]}
```

### 후보 (Candidates)

#### Candidate object 응답 구조

```jsonc
{
  "id": "...",                 // UUID
  "candidate_ip": "203.0.113.50",
  "candidate_kind": "C2",       // C2 또는 COMMUNICATION_STATUS
  "score": 85,                // C2 suspicion score (0-100)
  "severity": "CRITICAL",     // LOW/MEDIUM/HIGH/CRITICAL
  "evidence_count": 7,        // 근거 수
  "hosts": ["10.0.1.23"],     // 관측된 internal host
  "first_seen": "...",         // 첫 관측 시각
  "last_seen": "...",          // 마지막 관측 시각
  "evidence": [                // 탐지 근거 (요약)
    {
      "type": "PERIODIC_BEACON",
      "detector": "periodic_beacon",
      "metrics": { "cv": 0.12, "sample_count": 37 }
    }
  ],
  "adjustments": [             // 점수 조정 내역
    {
      "kind": "DETECTOR_WEIGHT_PERIODIC_BEACON",
      "points": 5,
      "explanation": "detector weight 적용: periodic_beacon x2.0"
    }
  ]
}
```

`COMMUNICATION_STATUS`는 C2 악성 점수와 분리된 운영 후보이다. 동일 initial sequence의
주기적 outbound SYN 재전송은 `TCP_COMMUNICATION_ATTEMPT_PATTERN` evidence로 표현하며,
`NO_COMPLETION_OBSERVED`는 응답 부재를 기록할 뿐 host/service 통신 불가를 확정하지 않는다.
Connection별 분석 예산을 초과하면 기존 C2 입력을 보존하고
`TCP_COMMUNICATION_ATTEMPT_ANALYSIS_INCOMPLETE` evidence로 불완전성을 알린다.

#### API 엔드포인트

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/candidates` | 200 | 모든 후보 (paginated, filtered) |
| `GET` | `/api/v1/candidates/{id}` | 200 | Candidate 상세 |
| `PATCH` | `/api/v1/candidates/{id}` | 200 | 메모/명 표시 수정 |
| `DELETE` | `/api/v1/candidates/{id}` | 200 | 삭제 결과 반환 |
| `GET` | `/api/v1/analysis-jobs/{job_id}/candidates` | 200 | 특정 분석의 후보 |
| `GET` | `/api/v1/analysis-jobs/{job_id}/candidates/{id}` | 200 | 분석 기반 candidate |

**Candidate 목록 query parameters**:

- 공통: `page`, `page_size`, `severity`, `verdict`, `workflow_status`, `minimum_score`,
  `include_suppressed`, `sort`, `ti_filter`
- `sort`: `score`, `candidate_ip`, `first_seen`, `last_seen`, `severity`, `ti_priority`에
  `-` prefix를 붙이면 내림차순
- `ti_filter`: `POSITIVE`, `MISP_MATCH`, `INCOMPLETE`
- 예: `?minimum_score=40&severity=HIGH&workflow_status=NEEDS_REVIEW&ti_filter=POSITIVE&sort=-ti_priority`

---

### Allowlist (허용 목록)

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/allowlist` | 200 | 현재 allowlist 조회 |
| `POST` | `/api/v1/allowlist` | 201 | 항목 추가 (IP/CIDR/domain/fingerprint/trusted service) |
| `DELETE` | `/api/v1/allowlist/{entry_id}` | 204 | 항목 삭제 |

**Request body (`AllowlistCreate`)**:

```jsonc
{
  "type": "IP",
  "value": "203.0.113.10",
  "description": "Temporary trusted infrastructure",
  "enabled": true
}
```

위 예시는 만료 시각을 생략한다. `type`은 `IP`, `CIDR`, `DOMAIN_SUFFIX`, `TLS_FINGERPRINT`,
`CERT_FINGERPRINT`, `TRUSTED_DNS`, `TRUSTED_NTP` 중 하나다. `expires_at`은 생략할 수
있지만, 지정할 때는 반드시 미래의 ISO 8601 절대 시각이어야 하며 `Z` 또는 UTC offset을
포함해야 한다. 아래 날짜는 시간대 변환 예시이며 실행 시 미래 시각으로 바꿔야 한다.
`2026-08-20T10:30:00+09:00`은 저장·응답 시
`2026-08-20T01:30:00Z`에 해당하는 UTC 시각으로 정규화된다. timezone 없는
`2026-08-20T10:30`, 날짜만 있는 값, 이미 만료된 시각은 `422`로 거부된다.

`DOMAIN_SUFFIX`는 입력의 대소문자·점 표기를 보존한다. 설정의 맨 앞 점 하나와 끝 점 하나는
비교에서만 무시한다. 예를 들어 `.Example.test.`는 `example.test`와 `a.example.test`에는
일치하지만 `notexample.test`에는 일치하지 않는다. 공백·빈 레이블·IP 주소·유효하지 않은
IDN 표기는 거부한다. IDN은 표준 라이브러리로 손실 없이 왕복 가능한 제한된 문자만 지원한다.

---

### Payload 서명 (Payload Signatures)

분석가가 Flow C2로 라벨링 후 생성한 페이로드 시그니처를 관리한다.

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/payload-signatures` | 200 | 모든 시그니처 목록 |
| `PATCH` | `/api/v1/payload-signatures/{id}` | 200 | 활성화/임계값/가중치 수정 |
| `DELETE` | `/api/v1/payload-signatures/{id}` | 200 | 삭제 결과 반환 |

**Request body (`PayloadSignatureUpdate`)**:

```jsonc
{
  "name": "sig-1",                      // 시그니처 이름 (선택)
  "description": "...",               // 설명 (선택)
  "enabled": true,                    // 활성화 여부 (선택)
  "length_tolerance_ratio": 0.1,     // 길이 허용 범위 비율 (0–1, 선택)
  "entropy_tolerance": 0.5,          // 엔트로피 허용 차이 (0–4, 선택)
  "simhash_max_distance": 6,         // 구조적 매칭 최대 해밍 거리 (0–32, 선택)
  "exact_match_weight": 1.0,         // 포트 조건과 전체 해시 일치
  "payload_only_weight": 0.2,        // 포트 조건 불일치, 전체 해시 일치
  "simhash_weight": 0.75,            // SimHash 통과 (접두부 일치 포함)
  "prefix_only_weight": 0.75         // 접두부만 통과
}
```

각 배율은 선택 사항이다. 0~1의 유한한 JSON 숫자만 허용한다. `null`, 문자열, 불리언은 거부한다.
생략하면 기존 값을 유지하며 배율이 없는 이전 서명에는 위의 배율 기본값을 적용한다. 0은 해당 일치 방식을
끄며 다른 방식으로 대체하지 않는다. 예를 들어 `{"simhash_weight": 0.4}`만 전송하면 SimHash 통과 시
기본 기여도는 32점이 된다. [점수 적용 순서](human-guided-detection.md#8-match-판정)를 참고한다.

> **주의**: 요청 body는 `extra="forbid"`이다. 알려진 필드가 아닌 값은 422 응답으로 거부된다. 최소 하나의 필드를 지정해야 한다.

---

### Flow 라벨링 (Flow Labels)

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/analysis-jobs/{job_id}/flow-labels` | 200 | 작업별 판정 이력. `development_only=true`이면 검토자가 승인한 개발용 버전만 조회 |
| `POST` | `/api/v1/analysis-jobs/{job_id}/flow-labels` | 201 | Flow에 C2/BENIGN/UNKNOWN 판정 추가 |

**Request body (`FlowLabelCreate`)**:

```jsonc
{
  "flow_id": "0123456789abcdef01234567", // Flow 조회에서 받은 24자리 소문자 hex ID
  "verdict": "C2",                   // C2 / BENIGN / UNKNOWN(판정 보류)
  "confidence": "HIGH",             // CONFIRMED/HIGH/MEDIUM
  "note": "반복 payload와 통신 패턴을 검토함", // 비어 있지 않은 메모
  "create_signature": false,
  "development_review": "OFF"         // 기본값 OFF. LABEL 또는 LABEL_AND_SIGNATURE는 별도 승인
}
```

근거를 `note`에 기록한다(공백만 입력할 수 없음). 서버가 판정자 `created_by`, 출처 `review_source`,
기록 시각 `created_at`, 작업·데이터셋·Flow 식별자와 `flow_snapshot`을 저장한다. `UNKNOWN`은
정상 판정이 아니며 기존 정상 판정에 따른 서명 충돌 제한을 풀지 않는다.

완료된 C2 작업에서 개인 계정 분석가가 `CONFIRMED`로 확인한 C2 또는 BENIGN만 `LABEL`로
편입할 수 있다. `LABEL_AND_SIGNATURE`는 C2에 한해 원본 payload 해시와 프로토콜·방향·서비스
포트를 포함한다. 두 옵션 모두 `create_signature: false`가 필수이며 운영 규칙을 생성하지 않는다.
승인본은 판정과 함께 `development_sample`에 저장한다. `schema=flow-feedback-v1`,
`split=DEVELOPMENT`, `approval`, `signature`, `revision`(내용의 SHA-256 식별자)을 담는다.
서버가 승인 기록을 확인할 수 없으면 승인 이력 조회는 `409 INVALID_REVIEW_REVISION`을 반환한다.
페이지는 1부터, `page_size` 기본 50, 최대 200이다. 승인본 하나는 UTF-8 JSON 40 KiB까지 허용한다.
초과 시 자르지 않고 저장 전 `422 INVALID_REVIEW_SAMPLE`로 거절한다. Web은 한 번에 5개씩 조회한다.
과거 승인 이력은 최신 판정과 다를 수 있고
자동 학습이나 독립 평가 정답이 아니다. 일반 판정과 AI 해석은 자동 편입되지 않는다.

---

### Detection Guidance (탐지 조정 가이드)

최신 수동 판정이 C2로 확정된 Flow에서만 조회한다. 미판정·판정 불명·BENIGN은
`409 C2_LABEL_REQUIRED`다. `actual_publication`은 해당 IP가 최초에 후보로 게시됐는지를 나타내며,
그 Flow나 서비스 자체를 탐지했다는 의미가 아니다. `initially_detected`는 저장된 상한을 적용하기
전의 반사실 점수 조건이다. 실제 게시 여부는 이 값에서 유추하지 않는다.

`publication_policy`는 최초 게시 기록에 대응하는 정책 버전, 최소 점수, 후보 한도,
단일 호스트 탐지 설정과 대상 IP다. 확인할 수 없는 정책은 `null`이며 현재 기본값으로 채우지 않는다.
`TOP_N_CAP`은 선정 대상이었으나 상한을 넘은 경우로 `BELOW_MINIMUM`과 구별한다.
작업 정보 화면의 단일 호스트 비교는 `single_host_detection_enabled: true`, 헌팅 비교는 여기에
`c2_policy_version: service-v1`을 추가해 별도 자식 작업을 요청한다. 원본 및 전역 설정은 그대로이며
두 결과의 차이는 탐지 성능 개선을 뜻하지 않는다.

`rescore_candidate_present: false`이면 재평가 근거가 없다. 이때 `current_score`의 0과
`score_gap`은 호환용 값으로, 실제 0점 후보나 기준 미달을 뜻하지 않는다. 정책 적용 전 후보만
있으면 `rescore_candidate_present`와 `suppressed_by_policy`가 모두 `true`일 수 있다.

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/analysis-jobs/{job_id}/flows/{flow_id}/detection-guidance` | 200 | 탐지 실패 원인 + 수정 권장 |

**응답 필드** (실제 값과 추천 종류는 flow 및 정책에 따라 달라진다):

```jsonc
{
  "flow_id": "0123456789abcdef01234567",
  "candidate_ip": "203.0.113.50",
  "actual_publication": {
    "scope": "IP", "status": "NOT_PUBLISHED", "reason": "BELOW_MINIMUM",
    "retention": "NOT_RETAINED", "score": 5
  },
  "initially_detected_basis": "COUNTERFACTUAL_SCORE_THRESHOLD",
  "recommendations_basis": "COUNTERFACTUAL_RESCORING",
  "suppressed_by_policy_basis": "COUNTERFACTUAL_RESCORING",
  "rescore_candidate_present": true,
  "initially_detected": false,
  "suppressed_by_policy": false,
  "conditions": [              // 실제 성립한 탐지 조건
    {
      "evidence_type": "COMMON_DESTINATION",
      "detector": "common_destination",
      "description": "...",
      "raw_score": 12,
      "contribution": 12,
      "current_weight": 1.0,
      "weighted_contribution": 12,
      "metrics": { ... }
    }
  ],
  "adjustments": [...],        // 점수 조정 내역
  "current_score": 38,         // 현재 점수
  "minimum_candidate_score": 40, // 임계값
  "score_gap": 2,              // max(0, 임계값 - 현재 점수)
  "recommendations": [          // 권장 변경안
    {
      "kind": "DETECTOR_WEIGHT",
      "detector": "common_destination",
      "current_value": 1.0,
      "recommended_value": 1.25,
      "projected_score": 41,
      "score_gain": 3,
      "risk": "MEDIUM",
      "rationale": "...",
      "risk_note": "..."
    }
  ],
  "recommended_reanalysis": {  // 재분석 payload (예시)
    "minimum_candidate_score": 40,
    "detector_weights": {"common_destination": 1.25}
  },
  "warnings": [                // 주의 사항
    "동일 데이터셋에서 계산된 점수는 새 데이터 집합과는 다를 수 있습니다"
  ]
}
```

---

### Detector 가중치 Preset (Detector Weight Presets)

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `GET` | `/api/v1/detector-weight-presets` | 200 | preset 목록 |
| `POST` | `/api/v1/detector-weight-presets` | 201 | 새 preset 생성 |
| `PATCH` | `/api/v1/detector-weight-presets/{id}` | 200 | preset 이름/값 수정 |
| `DELETE` | `/api/v1/detector-weight-presets/{id}` | 200 | 삭제 결과 반환 |

**Request body (`DetectorWeightPresetCreate`)**:

```jsonc
{
  "name": "my-preset",
  "description": "",
  "detector_weights": {
    "common_destination": 1.5,
    "periodic_beacon": 2.0,
    "non_well_known_port": 1.0
  }
}
```

---

### PCAP export

| Method | Path | Status | 설명 |
|--------|------|--------|------|
| `POST` | `/api/v1/pcap-exports` | 201/202/200 | sync 생성, active async 접수/재사용, retained terminal async 재사용 |
| `GET` | `/api/v1/pcap-exports/{id}` | 200 | 모든 lifecycle 상태 조회 |
| `POST` | `/api/v1/pcap-exports/{id}/cancel` | 200/202/409 | queued 취소, running cooperative 취소 요청, terminal 충돌 |
| `GET` | `/api/v1/pcap-exports/{id}/download` | 200/409 | 완료 artifact 다운로드 또는 상태별 충돌 |

기본 `hybrid` admission은 trusted source work가 **32 MiB 이하이면서 100,000 packet 이하**일 때만 기존 bounded sync path를 선택한다(경계 포함). 어느 estimate든 unknown이거나 threshold를 초과하면 durable async job이다. `sync_only`는 새 요청만 sync로 되돌리며 이미 접수한 async status/cancel/download와 worker는 drain 완료까지 계속 동작한다.

`Idempotency-Key` header와 호환 body `idempotency_key`는 선택 사항이며 최대 128자다. 둘이 다르면 `422 PCAP_EXPORT_IDEMPOTENCY_KEY_CONFLICT`다. Principal-scoped idempotency/coalescing lookup은 새-job queue/per-principal capacity 검사보다 먼저 수행되므로 queue가 가득 차도 replay는 성공한다. 새 work만 `429 PCAP_EXPORT_QUEUE_FULL`과 양의 `Retry-After`를 받는다.

- Small sync 결과: `201`, `execution_mode=SYNC`, 기존 terminal `COMPLETED|FAILED` schema와 즉시 download 호환성을 유지한다. Process-local sync semaphore 초과는 `429 PCAP_EXPORT_BUSY`다.
- 새 또는 재사용 active async 결과: `202`, `Location: /api/v1/pcap-exports/{id}`, `Retry-After: 1`.
- Retained terminal async replay: `200`과 `Location`. Sync replay는 `201` 호환성을 유지한다.
- `GET status`: 모든 상태에서 `200`; absent/expired는 `404 PCAP_EXPORT_NOT_FOUND`.

Active `QUEUED|RUNNING` 응답에는 ID, status/execution mode, progress phase/percent/counters, cancellation flag, attempt/max attempts, source generation, timestamps, `status_url`, nullable `download_url`/error만 의미 있게 존재한다. `sha256`, `size_bytes`, `capture_format`, `filename`과 기타 artifact metadata는 absent/null이며 만들지 않는다. `COMPLETED`만 기존 export metadata 전체와 non-null `download_url`을 제공한다. Progress는 retry를 가로질러 monotonic high-water mark이며 active/unsuccessful terminal은 0..99, verified completion만 100이다.

Cancellation body는 `{"reason":"optional 1..500 characters"}`다. Queued는 `200 {"cancelled":true,"cancellation_requested":true,"status":"CANCELLED"}`, running은 `202 {"cancelled":false,"cancellation_requested":true,"status":"RUNNING"}`, already-cancelled는 idempotent `200`, completed/failed는 `409`와 `reason=already_finished`다. 실행 중 CPU/object call을 강제 종료했다고 주장하지 않는다.

Download는 `COMPLETED`만 Stage 7 validated streaming `200`을 반환한다. `QUEUED|RUNNING`은 `409 PCAP_EXPORT_NOT_READY`와 현재 status detail, `CANCELLED`는 `409 PCAP_EXPORT_CANCELLED`, `FAILED`는 저장된 stable error code다. 성공 응답은 정확한 `Content-Length`, `X-Content-Type-Options: nosniff`, 정제된 server filename을 포함한다. `Range`는 무시하고 전체 body를 `200`으로 반환한다.

기존 scalar 조건은 모두 AND다. `include_filters`와 `exclude_filters`는 각각 최대 20개 group이며, group 내부 active field는 AND, 각 group 목록은 OR로 평가한다. Nested `candidate_ip`는 exact IP/CIDR, `port`는 inferred external service port, `source_port`/`destination_port`는 transport port, `has_payload`는 개별 packet payload를 의미한다.

```jsonc
{
  "job_id": "analysis-id",
  "candidate_id": null,
  "internal_host_ip": "10.0.0.12",
  "protocol": "TCP",
  "include_filters": [{"candidate_ip":"203.0.113.0/24","destination_port":443,"direction":"OUTBOUND","has_payload":true}],
  "exclude_filters": [],
  "idempotency_key": "optional-compatibility-alias"
}
```

완료 metadata에는 source manifest/count/scan limits와 counters, truncation, repository-computed size/SHA, capture format와 server filename이 포함된다. Artifact는 immutable staging upload와 remote-size verification 뒤 lifecycle transaction에서 metadata-last로 연결되고 `COMPLETED`가 마지막에 기록된다. 따라서 public metadata가 incomplete bytes를 가리키지 않는다. Missing/corrupt source/artifact, parser/limit semantics와 sanitized storage mappings은 기존 Stage 3–7 계약을 유지한다.

---

## 에러 응답

Controller가 처리하는 API 오류의 공통 포맷은 다음과 같다. Framework의 미등록 경로 등은
별도 `detail` 응답을 반환할 수 있으므로 모든 HTTP 오류를 이 구조로 단정하지 않는다.

```jsonc
{
  "error": {
    "code": "RATE_LIMIT_EXCEEDED", // 에러 코드
    "message": "too many requests",
    "details": null,            // 추가 정보
    "request_id": "..."         // 요청 추적 ID
  }
}
```

| HTTP Status | 의미 |
|-------------|------|
| 400 | 잘못된 요청 형식/내용 |
| 401 | 인증 실패 |
| 403 | 권한 부족 |
| 404 | 리소스 없음 |
| 409 | 충돌 상태 (ex: offline job에 inline flows 전달) |
| 413 | 요청/업로드 크기 한도 초과 |
| 422 | 요청 모델·필드 validation 실패 |
| 429 | Rate limit 초과 |
| 500 | 서버 내부 에러 |
| 503 | 준비되지 않은 저장소·계정 설정 또는 비활성 기능 |

---

## OpenAPI spec

아래는 직접 노출한 로컬 Controller의 URL 예시다. 실제 배포에서는 설정된 공개 origin을
사용하며, named-account 모드에서는 이 문서 경로도 VIEWER 이상 인증이 필요하다.
같은 origin에서 로그인한 cookie 세션 또는 허용된 Bearer로 접근한다.

- **Swagger UI**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`
- **OpenAPI JSON**: `http://localhost:8000/openapi.json`

CLI에서 spec을 추출하여 문서화 또는 코드 생성에 사용한다:

```bash
curl --fail --show-error \
  -H "Authorization: Bearer $C2HUNTER_API_TOKEN" \
  "$C2HUNTER_API_BASE_URL/openapi.json" > c2hunter-openapi.json
```

## 외부 연동 예제 (Python)

`requests`가 설치된 클라이언트에서 실행한다. `C2HUNTER_API_BASE_URL`은 배포의 공개
origin, `C2HUNTER_API_TOKEN`은 허용된 ANALYST 이상 자동화 token으로 설정한다.
PCAP는 multipart가 아닌 원본 binary body로 전송한다. 폴링 시간 초과는 서버 작업을
취소하지 않으므로 출력한 ID로 상태를 다시 확인한다.

```python
import os
import time
import uuid
from pathlib import Path

import requests

BASE = os.environ["C2HUNTER_API_BASE_URL"].rstrip("/")
session = requests.Session()
session.headers["Authorization"] = f"Bearer {os.environ['C2HUNTER_API_TOKEN']}"


def request_json(method, path, **kwargs):
    response = session.request(method, f"{BASE}{path}", timeout=(10, 120), **kwargs)
    response.raise_for_status()
    return response.json()


def wait_terminal(path, active_states, attempts=120):
    for _ in range(attempts):
        result = request_json("GET", path)
        if result["status"] not in active_states:
            return result
        time.sleep(1)
    raise TimeoutError(f"Polling stopped; server work may continue: {path}")


# 1. 먼저 작업 ID를 확보한 뒤 원본을 업로드한다.
capture = Path("suspicious.pcap")
job = request_json("POST", "/api/v1/pcap-analysis-jobs/initiate", json={
    "name": "suspicious-traffic",
    "filename": capture.name,
    "idempotency_key": str(uuid.uuid4()),
    "analysis_module": "c2",
    "internal_networks": ["10.0.0.0/8"],  # 실제 내부 CIDR로 교체
    "analysis": {"module": "c2"},
})
print(f"Job ID: {job['id']}")
with capture.open("rb") as source:
    request_json("PUT", f"/api/v1/pcap-analysis-jobs/{job['id']}/capture",
                 headers={"Content-Type": "application/vnd.tcpdump.pcap"}, data=source)

job = wait_terminal(f"/api/v1/analysis-jobs/{job['id']}", {
    "CREATED", "WAITING_FOR_SENSOR", "CAPTURING", "UPLOADING", "INGESTING", "ANALYZING",
})
if job["status"] not in {"COMPLETED", "PARTIALLY_COMPLETED"}:
    raise RuntimeError(f"Analysis ended without usable completion: {job['status']}")

# 2. 서버에서 점수순으로 정렬한 첫 페이지를 조회한다.
page = request_json("GET", f"/api/v1/analysis-jobs/{job['id']}/candidates",
                    params={"sort": "-score", "page": 1, "page_size": 5})
priority = page["items"]
for candidate in priority:
    print(candidate["candidate_ip"], candidate["score"], candidate["severity"])

if not priority:
    raise SystemExit("No candidate selected; review coverage and flows before concluding benign.")

# 3. 한 후보의 원본 패킷을 필터링하여 추출한다.
export = request_json("POST", "/api/v1/pcap-exports", json={
    "job_id": job["id"],
    "candidate_id": priority[0]["id"],
    "include_filters": [{"protocol": "TCP", "port": 443, "has_payload": True}],
})
print(f"Export ID: {export['id']}")
if export["status"] in {"QUEUED", "RUNNING"}:
    export = wait_terminal(f"/api/v1/pcap-exports/{export['id']}", {"QUEUED", "RUNNING"})
if export["status"] != "COMPLETED":
    raise RuntimeError(f"Export not completed: {export['status']}")

# 전체 파일을 메모리에 올리지 않고 새 파일로 저장한다. 기존 파일은 덮어쓰지 않는다.
with session.get(f"{BASE}/api/v1/pcap-exports/{export['id']}/download",
                 timeout=(10, 120), stream=True) as download:
    download.raise_for_status()
    with open(Path(export["filename"]).name, "xb") as output:
        for chunk in download.iter_content(1024 * 1024):
            output.write(chunk)
```

## Rate Limiting

모든 읽기 API에 공통 rate limit이 적용되는 것은 아니다. Controller의 rolling-window
limiter는 아래 admission 경로에 적용되며 초과 시 `429`와 `Retry-After`를 반환한다.

| 엔드포인트 범주 | 기본 한도 |
|----------------|----------|
| Legacy 개발 로그인 | client IP별 window 내 10회 (`C2HUNTER_DEV_LOGIN_RATE_LIMIT`) |
| Enrollment claim | client IP별 window 내 10회 (`C2HUNTER_ENROLLMENT_CLAIM_RATE_LIMIT`) |
| 인증된 `POST /analysis-jobs`, `/pcap-analysis-jobs`, `/pcap-exports` (모두 `/api/v1` prefix) | principal별 공유 window 내 30회 (`C2HUNTER_ANALYSIS_JOB_RATE_LIMIT`) |
| `POST /api/v1/analysis-jobs/{job_id}/discovery-queue` | principal별 별도 window 내 30회 (같은 `C2HUNTER_ANALYSIS_JOB_RATE_LIMIT` 설정, 위 생성 요청과 횟수는 별도 집계) |
| Health / Dashboard / 일반 읽기·다운로드 | 위 rolling-window limiter 없음; 인증·조회/출력 한도는 별도 적용 |

Window 길이는 `C2HUNTER_RATE_LIMIT_WINDOW_SECONDS`(기본 60초), 횟수는 각 별도 설정으로
조절한다. Named-account 로그인은 [authentication.md](authentication.md)의 별도 로그인
제한을 사용한다. PCAP export의 queue/capacity/sync semaphore 제한은 위 lifecycle 절을
참조한다. 이 제한을 전체 API에 대한 전역 분산 rate limit으로 해석하지 않는다.
