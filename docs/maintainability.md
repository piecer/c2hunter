# 유지보수 가이드

이 문서는 개발자가 기능 변경 위치와 회귀시험을 찾기 위한 코드 지도다. 배포 구조는
[architecture.md](architecture.md), 기능별 HTTP 계약은 해당 API 문서가 권위다.
대규모 파일 분할 자체가 목표가 아니라, 서로 다른 변경 이유와 부작용의 소유자를 분리한다.

## 변경 위치

| 변경하려는 책임 | 소유 모듈 | 여기에 넣지 않는 것 |
|---|---|---|
| HTTP 조립, route, 인증 연결, 결과 publication | `controller/src/c2hunter_controller/app.py` | 새로운 후보 표현/점수 계산 규칙 |
| 명시적 application lifespan, 결과 consumer, investigation 수명 연결 | `controller/src/c2hunter_controller/app_lifespan.py` | 임의 hook registry, 서비스/설정 dependency bag, borrowed 저장소 close |
| 감사 보존 native callback과 retention generation | `controller/src/c2hunter_controller/auth_retention.py` | router handler 등록, 다른 서비스의 종료 정책 |
| 후보 public projection, TI 요약, workflow 결합/정렬 | `controller/src/c2hunter_controller/candidate_read.py` | HTTP route, provider 호출, 결과 저장/ACK |
| dashboard 시각·집계·bounded 표현 | `controller/src/c2hunter_controller/dashboard_read.py` | 앱 초기화, 새 capture/analysis 실행 |
| worker C2 후보 cap/metadata 검증/안정 ID | `controller/src/c2hunter_controller/c2_result_admission.py` | repository write, job 전환, queue ACK |
| C2 flow/context/scoring 옵션 공통 구성 | `analysis/src/c2hunter_analysis/c2_input.py` | adapter별 필수 키/기본값, detector 실행, 출력 직렬화 |
| Controller/Worker C2 진입점 | `controller/src/c2hunter_controller/jobs.py`, `sensor/worker/src/c2hunter_worker/analysis.py` | 공통 flow 변환/옵션 계산의 복제 |
| Enrichment pool/future/capacity/background repository 소유 | `controller/src/c2hunter_controller/candidate_enrichment_runtime.py` | provider 정책, management 등록, primary repository 종료 |
| Detector weight preset 저장 도메인 | `controller/src/c2hunter_controller/_detector_preset_storage.py` | schema 변경, generic CRUD, 다른 도메인의 transaction 소유 |
| 후보 결과 저장·교체, 단건/필터/page/ref/set 조회 | `controller/src/c2hunter_controller/_candidate_result_storage.py` | workflow 변경, job publication/삭제, schema 변경, 새 transaction 정책 |
| 후보 판단/조치/TI/MISP 이력, claim, workflow 집계 | `controller/src/c2hunter_controller/_candidate_workflow_storage.py` | 후보 결과 replacement/page/ref, publication, provider 실행, 새 transaction 정책 |
| 분석용 도메인 값/프로토콜 | `analysis/src/c2hunter_analysis/domain.py` | FastAPI/Pydantic/저장소 구현 |
| detector registry와 공통 실행 순서 | `analysis/src/c2hunter_analysis/detectors.py` | 추출된 beacon family의 재구현 |
| evidence 생성/그룹·역할 helper | `analysis/src/c2hunter_analysis/_detector_common.py` | registry 역참조, transport |
| packet/directional/단일-host beacon | `analysis/src/c2hunter_analysis/detector_beacons.py` | 최종 candidate 점수/저장 |
| 가중치·정책 감점·volume cap·최종 정렬 | `analysis/src/c2hunter_analysis/scoring.py` | detector 실행, HTTP/schema 의존성 |
| Web route/provider 조립과 기존 미분리 화면 | `web/src/App.tsx` | 분석 이력의 query/mutation 재구현 |
| 분석 이력 화면/URL codec/결과 요약 | `web/src/AnalysisHistory.tsx` | 독립 QueryClient, 직접 fetch/XHR |
| 후보 상세 route와 해당 AI/enrichment/evidence 표시 | `web/src/CandidateDetail.tsx` | App/provider 조립, 새 인증 소유자 |
| Job/candidate flow 검토와 retained operation owner | `web/src/FlowReview.tsx` | presentation history를 operation owner로 대체, 새 transport |
| 공유 Job 타입/종료 상태 | `web/src/analysis.ts` | React 컴포넌트, API 요청 |
| 목록 envelope, 기존 formatting, query 표시 | `web/src/listData.ts`, `viewFormatting.ts`, `AsyncState.tsx` | 페이지 업무 규칙, 인증 상태 |
| Web transport/인증 epoch | `web/src/api.ts`, `authentication.ts` | 개별 화면 표현 |

## 의존성 방향

```text
Controller app
  ├─ candidate_read / dashboard_read
  └─ c2_result_admission → analysis.candidate_selection
Controller jobs / Worker analysis → analysis.c2_input → analysis.domain
Controller app → candidate_enrichment_runtime
Controller app → app_lifespan → auth_retention / candidate_enrichment_runtime
Repository facades → _detector_preset_storage / _candidate_workflow_storage
Repository facades → _candidate_result_storage

Analysis detector registry
  ├─ detector_beacons → _detector_common → domain / tcp_sessions
  └─ other detectors
Analysis scoring → domain

Web App → AnalysisHistory
               ├─ api / authentication / existing navigation hooks
               ├─ analysis (domain types)
               └─ AsyncState / listData / viewFormatting
Web App → CandidateDetail → FlowReview
Web App → FlowReview.JobFlowReviewPanel
```

- Analysis는 표준 라이브러리와 `c2hunter_analysis`만 import한다. Controller의 schema를
  재사용하려고 Analysis에 Pydantic/Controller 의존성을 추가하지 않는다.
- 추출한 detector 구현은 registry facade를 역수입하지 않는다. 공개 import 경로는
  `c2hunter_analysis.detectors`의 명시적 re-export로 유지한다.
- read model과 Web leaf는 composition root(`app.py`/`App.tsx`)를 역수입하지 않는다.
- 재사용이 필요하다는 이유만으로 모든 것을 `utils.py`에 넣지 않는다. 도메인 책임이
  명확한 모듈에 두고, 작은 독립 책임이 실제로 여러 곳에서 쓰일 때만 공유한다.
- 저장소 read adapter의 추출은 SQL 최적화나 snapshot/transaction 보장을 새로 제공하지
  않는다. 기존 조회 비용과 일관성 계약은 별도로 평가해야 한다.

## 반드시 유지할 계약

### C2 결과와 scoring

- worker의 `candidate_selection`에는 정확한 필드/타입/count 관계가 있다. Python의
  `bool`이 `int`의 하위 타입이라는 이유로 count에 허용하지 않는다.
- worker가 이미 생략한 후보 수를 수신한 후보 길이로 덮어쓰지 않는다. 최종 cap은 저장된
  job 설정이 권위다.
- 안정 ID는 기존 UUID5 namespace와 `c2hunter:{job_id}:candidate:{index}` 규칙을 따른다.
  필터링/정렬/선택 이후 index를 정하며 기존 ID의 `setdefault` 의미를 보존한다.
- admission은 후보와 selection metadata를 반환한다. 호출자가 기존 publication 경계에서
  job에 반영하며, durable write/CAS 이후에만 기존 enrichment/ACK 경로가 진행된다.
- operational evidence는 결과의 관측/시각/host/sensor 사실로 남지만 C2 점수와 감점의
  독립 근거로 사용하지 않는다.
- detector weight 소수값을 중간에서 반올림하지 않는다. adjustment 순서·설명과 최종
  TCP-session cap의 적용 위치는 출력 계약이다.
- exact analyst signature가 우회하는 감점의 범위를 확대하지 않는다.
- 단일-host 모드, aggressive outbound TCP-control suppression, evidence version/metrics/
  warnings, detector registry 순서는 유지보수 리팩터링에서 변경하지 않는다.
- Controller는 일부 입력 키와 `periodicity_min_samples`를 필수로 요구하지만 Worker는
  선택 키에 기본값을 적용한다. 이 차이를 공통 helper의 임의 기본값으로 없애지 않는다.
  C2 preparation의 now/문자열 timestamp parser는 adapter에서 전달하며, detector registry와
  scoring 호출은 기존 진입점에 남긴다. custom detector와 scoring은 같은 context.parameters를 본다.

### 자원과 트랜잭션 소유권

- `FastAPI(lifespan=controller_lifespan)`은 router include 전에 설정한다. framework의 child
  lifespan/state 합성을 유지하고, legacy startup/shutdown 리스트를 다시 실행하지 않는다.
  `app.state.lifecycle`은 고정된 여섯 종류의 owner를 조립한다. HTTP/provider 구성은 app에 둔다.
- 시작은 local AI → investigation → local analysis → ordinary consumer → retention first pass,
  종료는 retention → local AI → investigation → baseline → local analysis → result owner 순서다.
  단순 LIFO로 바꾸지 않는다. 시작 실패에서도 이미 획득/시도한 자원과 constructor-owned 자원의
  정리를 수행하며, investigation의 partial-start close를 중복 호출하지 않는다.
- controller-owned teardown만 하나의 shielded task로 기다린다. 임의 included-router context를
  다른 task로 이동하지 않는다. 첫 시작/본문/취소 예외를 보존하고, cleanup 오류를 성공으로
  숨기지 않는다. 정리 실패로 quiescence가 불명확한 후속 owner는 reachable 상태로 유지한다.
- `AuditRetentionLifecycle`은 entry가 사용하는 정확한 generation을 반환한다. 오래된 context가
  나중에 만들어진 retention owner를 닫지 않는다. 시작 취소 중 후속 취소/진단 오류는 첫
  `CancelledError`를 대체하지 않고 cause로 남긴다. 반복 retention context 지원을 전체
  production application의 restart 보장으로 해석하지 않는다.
- Enrichment의 active/retired pool과 semaphore 세대, futures, background repository는
  runtime owner가 관리한다. app는 정책 선택과 provider 처리를 유지한다. ticket은 원래
  세대의 permit을 한 번만 반환하며, borrowed primary repository는 닫지 않는다.
- 종료는 admission fence/cancel, 기존 shared request gate/result consumer 정지, pools drain,
  worker repository close의 기존 순서를 따른다. callback 등록/cancel과 drain을 소유권 lock
  안으로 옮기지 않는다. 이는 임의 provider를 강제 중단하거나 bounded shutdown을 보장하지 않는다.
- Enrichment generation은 pending 저장 후 선택한다. native submit 전에 ticket을 등록하고,
  drain은 pre-fence admission·callback 설치·finalizer가 끝나기 전 완료를 반환하지 않는다.
  submit이 enqueue 후 실패해도 aborted wrapper는 provider를 실행하지 않는다. 실패한 세대는
  fence하며 자동 재제출하지 않는다. 명시적 설정 변경으로 같은 크기의 새 세대를 만들 수 있다.
- 설정 변경은 같은 app 안에서 prepare → versioned CAS-save → publish를 직렬화한다.
  factory 실패는 저장 전에 발생하고, CAS/save 실패의 staging cleanup이 원래 오류를 가리지 않는다.
  publish 뒤 old pool retirement 실패를 이유로 이미 저장한 설정을 되돌리지 않는다.
- `stop()`은 ordinary cancellation/rejection 오류를 기록하고 나머지 취소를 시도한다.
  caller는 이후 gate/consumer를 정지하고 반드시 `drain()`까지 호출한다. drain은 모든 pool
  join을 시도하되 quiescence가 불명확하면 worker repository를 닫지 않는다. 확인된 뒤에는
  각 소유 repository close를 한 번씩 시도하고, 첫 오류를 보존한 채 다른 close도 수행한다.
  `failure()`/`failures()`는 읽어도 지워지지 않는 내부 진단이며 새 HTTP 응답 필드가 아니다.
  완료 조건은 native join 전후에 모두 확인한다. join 중 기존 ticket에 들어온 취소의
  error publication이 끝나기 전에 성공을 반환하지 않는다.
- `wait()`는 returned Future snapshot 대기이지 durable 성공이나 teardown 완료가 아니다.
  worker persistence 복구, commit 응답 유실, cross-process 설정 동기화, crash recovery,
  세대/진단 history의 전역 상한과 전체 종료 시간 상한은 별도 계약이다.
- preset facade는 기존 lock/connection capture 경계를 유지한다. storage helper로 옮겼다는
  이유로 SQLite에 새 BEGIN/commit을 넣거나 PostgreSQL nested audit에 commit을 부여하지 않는다.
  `_serialize`, `_json`, `_audit`, get/list는 기존 call-time lookup을 유지한다.
- 후보 workflow facade는 원래 lock/connection context를 소유하고 helper는 이를 빌린다.
  PostgreSQL의 job-first → candidate lock → owner 재조회와 `_shared_cursor`의 borrowed
  transaction 판정을 바꾸지 않는다. read/audit helper가 caller의 transaction을 완료하면 안 된다.
- Memory의 nested merge와 SQL의 replacement, history 정렬, Python/PG의 malformed verdict
  판정은 같은 정책으로 정규화하지 않는다. workflow 집계의 PG SQL을 전체 history hydration으로
  바꾸지 않는다. SQLite MISP claim 오류는 기존처럼 caller rollback이 필요하며, 순수 추출을
  이 경로의 자동 복구로 설명하지 않는다.

### 후보 결과 저장·조회

- `_candidate_result_storage.py`는 Memory/SQLite/PostgreSQL의 `save_candidates`,
  `get_candidates`, `get_candidate`, `query_candidates`, `query_candidate_page`,
  `query_candidate_refs`, `list_candidate_sets` 구현을 소유한다. 공개 repository signature와
  Protocol은 유지하며, API의 public projection은 계속 `candidate_read.py`가 담당한다.
- 단순 결과 replacement는 job 완료 publication이 아니다. `complete_job_with_candidates`의
  validation/CAS/원자적 publication, job 삭제의 export/AI fence와 연쇄 정리는 기존 facade에 둔다.
  workflow의 변경·판단·이력·집계도 result helper로 합치지 않는다.
- Memory의 parent 검사·deep copy·insertion order를 유지한다. page/ref는 기존처럼 호출 시점의
  `query_candidates`를 사용하며, helper 추출을 이유로 새로운 바깥 lock을 추가하지 않는다.
- SQLite replacement의 `BEGIN IMMEDIATE`, parent 확인, DELETE/INSERT, commit/rollback과
  reader의 JSON materialization까지 기존 lock 범위를 유지한다. 같은 facade reader의 보호를
  다중 연결/다중 요청 전체의 snapshot 보장으로 확대 해석하지 않는다.
- PostgreSQL writer는 connection을 기존 facade lock 전에 capture한다. reader의
  `_shared_cursor`는 기존 transaction 소유권을 판정하며, borrowed transaction을 완료하지 않는다.
  query/sort 계산과 cursor 획득의 순서 및 실패 시점도 계약이다.
- SQL의 `_candidate_query_parts`는 기존 staticmethod 경로를 유지한다. 해당 helper와
  serializer/JSON/cursor hook을 미리 bound callable로 저장하지 않아 call-time 교체를 보존한다.
- backend별 동점 정렬·NULL/누락 값·변환 오류·중복 ID·빈 candidate set 차이는 의도적으로
  정규화하지 않는다. SQLite 일반 query의 JSON 필드와 page/ref의 indexed column 사용,
  IP 묶음·대표 선택·occurrence/duplicate count와 원래 SQL/parameter 순서도 그대로 유지한다.

### Web 이력과 비동기 작업

- 적용된 목록 상태는 URL, 입력 중 draft는 화면 상태, pending edit/delete는 해당 페이지
  인스턴스가 소유한다. URL signature를 React `key`로 사용해 페이지를 재생성하지 않는다.
- query key는 `['analysis-history', navigation.signature]`, 서버 page size는 50이다.
- ID는 기존 `encodeURIComponent`로 전달한다. 독립 화면에서도 같은 API client를 쓴다.
- `useListReturn`의 focus/scroll 복원과 App의 인증 epoch 기반 Shell 경계를 유지한다.
- 관찰되지 않은 count는 0이 아니다. C2/Network/DDoS summary의 구분, coverage 경고,
  DDoS list에서 알 수 없는 detail 한도를 유지한다.
- 순수 이동에서는 CSS/labels/DOM 순서와 권한별 기능 노출을 함께 바꾸지 않는다.
- 후보 flow의 8개 retained operation owner와 50개 presentation history는 서로 다른 수명이다.
  닫기/숨기기는 unmount가 아니며, old token의 권한은 route ABA나 새 목록 응답으로 부활하지 않는다.
  layout cleanup, synchronous pending/pinned admission과 named-session export의 취소 정책을 유지한다.

## 테스트 선택

빠른 수정 루프에서는 관련 파일을 먼저 실행한다. 아래 선택은 최종 전체 gate의 대체가 아니다.

Go 연동 시험은 offline producer 검증을 위해 `GOTOOLCHAIN=local`을 사용한다.
`go version`과 `(cd sensor && go env GOVERSION)`이 다르면 모듈 빌드 성공만으로
시험 환경이 준비된 것이 아니다. `sensor/go.mod`가 요구하는 버전의 실제 Go 실행 파일을
검증 프로세스의 PATH에서 선택하고 `GOTOOLCHAIN=local go version`으로 확인한다.
자동 다운로드를 허용하거나 go.mod/시험 기준을 낮추는 것으로 이 차이를 숨기지 않는다.

```sh
# Controller leaf와 기존 HTTP/publication 경계
.venv/bin/pytest -q \
  controller/tests/test_candidate_read.py \
  controller/tests/test_dashboard_read.py \
  controller/tests/test_c2_result_admission.py \
  controller/tests/test_dashboard_api.py \
  controller/tests/test_candidate_cap_publication.py \
  controller/tests/test_result_publication.py

# Analysis family/정책
.venv/bin/pytest -q analysis/tests

# 두 C2 adapter의 strict/default/clock/오류 계약
.venv/bin/pytest -q controller/tests/test_c2_adapter_preparation.py

# Enrichment owner와 preset 저장 도메인
.venv/bin/pytest -q \
  controller/tests/test_candidate_enrichment_runtime.py \
  controller/tests/test_candidate_enrichment_failures.py \
  controller/tests/test_candidate_enrichment_completion.py \
  controller/tests/test_detector_preset_storage.py

# 명시적 수명 조립, 첫 취소 보존 및 실제 ASGI/router 연결
.venv/bin/pytest -q \
  controller/tests/test_app_lifespan.py \
  controller/tests/test_app_lifespan_integration.py \
  controller/tests/test_account_auth_retention_runtime.py \
  controller/tests/test_account_auth_retention_lifespan.py \
  controller/tests/test_ai_investigation_supervisor_start_ownership.py

# 후보 workflow domain과 기존 reader/parent fencing
.venv/bin/pytest -q \
  controller/tests/test_candidate_workflow_extraction.py \
  controller/tests/test_candidate_workflow_storage.py \
  controller/tests/test_candidate_fencing.py \
  controller/tests/test_sqlite_candidate_reader_visibility.py

# 후보 결과 저장·조회 domain (실제 PostgreSQL gate는 아래 fixture가 필요)
.venv/bin/pytest -q \
  controller/tests/test_candidate_result_storage.py \
  controller/tests/test_candidate_result_postgres.py

# 운영 DB가 아닌 명시적으로 준비한 private PostgreSQL에서만 실행
# C2H_TEST_OWNED_POSTGRES_DSN="$OWNED_DSN" .venv/bin/pytest -q \
#   controller/tests/test_detector_preset_postgres.py
# 같은 private DSN에서 controller/tests/test_candidate_workflow_postgres.py도 실행한다.
# 후보 결과 저장·조회는 controller/tests/test_candidate_result_postgres.py로 검증한다.
# 기존 publication/fencing PG 시험은 동일 소유 DB의 {"dsn": ...} 파일을 H2H3_PG_FIXTURE로 받는다.
# fixture 미설정 skip이나 driver double을 실제 PostgreSQL 검증으로 세지 않는다.

# Web 독립 페이지와 실제 App의 navigation 경계
npm --prefix web run test:unit -- \
  tests/AnalysisHistoryPage.test.tsx \
  tests/AnalysisHistoryArchitecture.test.ts \
  tests/ResultNavigation.test.tsx \
  tests/Stage5HistoryInput.test.tsx \
  tests/Stage5HistoryProducer.test.tsx

# 독립 flow/detail 컴포넌트와 실제 App의 소유권/탐색 회귀
npm --prefix web run test:unit -- \
  tests/Phase2FlowReviewOwners.test.tsx \
  tests/Phase2CandidateDetailPage.test.tsx \
  tests/FlowReviewArchitecture.test.ts \
  tests/CandidateDetailArchitecture.test.ts \
  tests/FlowOwnerLifetime.test.tsx \
  tests/CandidateDetailNavigation.test.tsx

# 구조 검사 자체의 합성 positive/negative controls와 CI recipe
.venv/bin/pytest -q \
  controller/tests/test_analysis_structure.py \
  controller/tests/test_ci_pipeline_structure.py
```

최종 통합 전 `make test`, `make lint`, `make build`를 실행한다. detector 파일을 옮겼다면
`make test-coverage-analysis`도 실행한다. 전체 analysis 86%, 기존 detector 구현 전체 합산
90% 기준을 유지한다. 새 module을 만들었는데 기존 facade만 coverage 대상으로 남겨서는 안 된다.
Web route 추출은 `npm --prefix web run test:e2e -- e2e/view-navigation.spec.ts`로 실제 브라우저의
목록 복귀/키보드 focus/scroll까지 확인한다. 테스트용 preview 성공과 운영 GUI/LIVE sensor
배포 검증은 다른 결과다. `make build`는 container image까지 만들지만 서비스를 재시작하지 않는다.

## 자동 구조 검사

`make lint`가 `tools/check_analysis_structure.py`를 실행한다.

- 스캔 범위는 `analysis/src/c2hunter_analysis`의 Python source뿐이다. 새 미추적 구현도
  검사하므로 commit/stage 여부에 따라 gate에서 빠지지 않는다.
- application module을 import하지 않고 AST만 읽는다.
- 외부 dependency, 미해결 내부 module, runtime 정적 import graph의 cycle,
  beacon/common → registry 역참조, invalid source/empty inventory를 실패로 처리한다.
- 일반적인 module-level `typing.TYPE_CHECKING` 및 alias/negation을 구분한다.
  타입 전용 내부 back-reference는 cycle에서 제외하지만 금지된 외부 의존성은 여전히 거부한다.
  typing alias import는 모듈 최상위에 두고, 하위 package는 명시적 `__init__.py`를 둔다.
  함수 지역 typing alias의 scope 해석과 implicit namespace package는 지원 범위가 아니다.
- 디렉터리 열거/읽기 실패나 symlink는 불완전한 검사로 보고 실패시킨다. 성공한 일부
  파일만으로 전체 구조 검사를 통과했다고 판단하지 않는다.
- 검사 비용 제한은 디렉터리 항목 4,096개, source 256개, 파일당 1 MiB다. 이 한계는 품질 점수가 아니며, 정상 구조가
  이를 초과하게 되면 이유와 실제 스캔 비용을 검토해 변경한다. threshold를 몰래 낮추거나
  일괄 ignore를 추가하지 않는다.
- 정적 import graph 검사다. `importlib`/`__import__`, custom script 실행, 모든 Python
  동적 export/name binding을 해석하는 보안 도구가 아니다. 타입 검사는 mypy가 보완한다.

## 안전한 다음 리팩터링

1. 기존 호출자와 side effect를 추적한다. 가장 큰 파일이라는 이유만으로 나누지 않는다.
2. 원본의 observable behavior를 characterization으로 고정하고, 새 경계/회귀의 RED를 확인한다.
3. 한 책임씩 옮긴다. 타입/정렬/기본값/오류 mapping을 동시에 정리하지 않는다.
4. 원래 import/monkeypatch seam이 필요한 실제 호출자가 있는지 확인한다. 단순히 이름만
   re-export하고 테스트가 더 이상 실제 실행을 패치하지 않는 상태를 만들지 않는다.
5. 기능별 시험, 계약/fixture 소비자, coverage 대상까지 함께 이동한다.
6. 독립 리뷰와 최종 canonical gate를 실행한다. 실행하지 않은 운영 경로를 통과했다고 쓰지 않는다.

2차 구체화 범위와 검증 항목은
[2차 실행 계획](../.hermes/plans/2026-12-08_135811-maintainability-phase2.md)에 기록한다.
candidate-workflow 저장 책임, 명시적 lifespan, enrichment 실패 보정의 범위는
[3차 실행 계획](../.hermes/plans/2026-12-08_174249-maintainability-phase3.md)에 기록한다.
후보 결과 replacement/page/ref/query/set 분리의 보존 계약과 실행 결과는
[후보 결과 저장·조회 실행 계획](../.hermes/plans/2026-12-08_224832-candidate-result-storage.md)에 기록한다.
나머지 job publication·capture/artifact·sensor 저장 도메인 분리,
전역 generation/capacity 상한과 worker persistence/crash 복구는 별도 계약이 필요한 후속 과제다.
소유권 추출이나 일부 실패 보정을 기존의 모든 동시성 문제 해결로 표현하지 않는다.
