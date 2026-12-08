# C2Hunter 유지보수성 2차 실행 계획

기준: 병합된 master `6b9e8016d65c65826da8665724ce3d5b9d8bb540`.
PR #23 병합 및 origin/master와 로컬 HEAD의 일치를 확인했다. 1차 PR tip과 merged tree의 차이는 없다.
작업 브랜치: `refactor/maintainability-phase2`.

## 목표

1차 계획의 후속 네 영역을 실제로 진행한다. 공유 분석 입력, enrichment 자원 소유자,
트랜잭션이 있는 저장 도메인, FlowReview/candidate detail의 독립 경계를 만든다.
전체 저장소 파일을 한 번에 재설계하거나, 기존 수명 관리 정책을 새 정책으로 교체하지 않는다.

## 구체화한 범위와 판단

- 저장소 책임 분리는 detector-weight preset 도메인부터 Memory/SQLite/PostgreSQL 모두에
  적용한다. 기본 preset 전환에는 실제 lock/rollback/audit 계약이 있어, 단순 getter 이동이 아니다.
  다른 저장 도메인의 일괄 분리는 완료라고 주장하지 않는다.
- enrichment executor/semaphore/future/background-repository 수명을 단일 객체가 소유하게 한다.
  이미 존재하는 `auth_retention` lifespan shielding/순서를 유지한다. 두 deprecated decorator는
  같은 순서의 명시적 handler 등록으로 바꿀 수 있지만, 이것을 전체 lifespan migration이라 부르지 않는다.
- FlowReview 및 candidate detail을 UI와 해당 작업 소유권을 함께 옮긴다. 표시를 숨기는 것과
  소유권 종료를 구분하며, 새 provider/key/reset 정책은 넣지 않는다.
- Controller와 Worker의 필수 키/기본값 차이는 의도적으로 남기고 실제로 같은 변환·설정 계산만
  Analysis 아래에서 공유한다. core에 HTTP/Pydantic/repository 의존성을 추가하지 않는다.

## 작업·안전 규칙

- 기존 미추적 파일 35개, 운영 `.env`, 실행 중인 서비스/데이터를 읽거나 수정하지 않는다.
- 새 작업의 commit/push/PR/deploy는 이번 실행에 포함하지 않는다. 사용자 요청 시 별도 수행한다.
- 기존 파일은 V4A patch, 신규 파일은 write_file로 작성한다.
- 각 영역은 원본 characterization → 새 경계 RED → 최소 구현 → GREEN → 기존 소비자 회귀 순서다.
- 서로 파일 소유권이 다른 영역은 병렬 진행하지만, 영역 내부의 수직 slice 순서는 유지한다.
- 원본 비교는 고정 snapshot을 이용한다. 원본 시험을 새 모듈에 맞춰 통과시킨 결과와,
  새 구조/의존성 시험의 RED를 구분한다.
- SQL·schema·탐지 정책·public response·HTTP auth/transport·UI 디자인·기본값·deadline·coverage
  기준은 변경하지 않는다. 새 generic CRUD/rule framework나 거대한 dependency container는 만들지 않는다.
- 신규 동시성 결함이 재현되면 별도 regression과 영향 분석을 붙인다. source-only 가능성은
  실제 관측 결함/이번 추출 회귀로 혼동하지 않는다.

## P1. 공유 C2 입력 구성 (부모 소유)

파일:
- 신규 `analysis/src/c2hunter_analysis/c2_input.py`
- 수정 `controller/src/c2hunter_controller/jobs.py`
- 수정 `sensor/worker/src/c2hunter_worker/analysis.py`
- 신규 `analysis/tests/test_c2_input_preparation.py`
- 신규 `controller/tests/test_c2_adapter_preparation.py`

단계:
1. flow 변환, allowlist 유효시각, trusted DNS/NTP, payload signatures, scoring 옵션의
   원본 adapter 동작 및 입력 불변을 characterization한다.
2. 앱/Controller/Worker를 import하지 않는 공유 모듈의 seam test를 RED로 실행한다.
3. packet-local 필드 제거, ports/packet sizes/SYN 관측 normalization을 하나의 함수로 옮긴다.
   Controller의 누락 timestamp `KeyError`와 Worker의 Flow-constructor 오류 차이도 보존한다.
4. 명시적으로 전달한 now와 domain 값으로 context의 공통 parameters를 구성한다.
   시간/ID/선택 sensor/CIDR의 strict/default/coercion은 기존 adapter에 남긴다.
5. typed scoring 옵션을 공유하되, Controller의 필수 `periodicity_min_samples`와 Worker의
   기본값 1은 호출자에서 결정한다. 후보 cap/UUID/traffic summary/JSON serialization은 옮기지 않는다.
6. `run_detectors`, `_DETECTOR_REGISTRY`, `score_candidates`, adapter clock의 실제 call-time
   seam을 유지한다. custom detector가 context.parameters를 바꿨을 때 scoring이 보는 관계도 유지한다.
7. 기존 pipeline/custom/worker 시험과 신규 full-value/오류/불변 시험을 실행한다.

확인된 baseline: 기존 Controller pipeline/custom 26 PASS, worker 선택 32 PASS.
최초 baseline 명령의 잘못된 파일명은 collection 전에 실패했으며 실제 파일명을 찾아 수정했다.
기존 gate: `test_https_beacon_pipeline.py`, `test_https_packet_beacon_pipeline.py`,
`test_single_host_mode_pipeline.py`, `test_custom_detector_integration.py`,
`test_reanalysis_traffic_selection_pipeline.py`; worker `test_analysis.py`, `test_runtime.py`,
`test_worker_candidate_cap.py`; Analysis 전체.

## P2. Enrichment 실행기 소유권 (runtime 담당 소유)

파일:
- 신규 `controller/src/c2hunter_controller/candidate_enrichment_runtime.py`
- 수정 `controller/src/c2hunter_controller/app.py`
- 신규 `controller/tests/test_candidate_enrichment_runtime.py`
- 제한적 수정 `controller/tests/test_account_auth_retention_lifespan.py`: 실제 자원 접근 selector만 재연결

단계:
1. 기존 scheduling/settings/shutdown/publication 시험 baseline 확인, standalone owner 모듈 RED.
2. active/retired executor, generation별 semaphore, future set, stop event, thread-local worker
   repository와 세 lock을 `CandidateEnrichmentRuntime`에 모은다.
3. app는 정책 조회·management 등록·후보 선택·provider 처리·오류 mapping을 유지한다.
   factory/clock/UUID/실행/wait/repository 호출은 기존 call-time lookup을 전달한다.
4. `submit`의 executor/semaphore capture → pending 생성/저장 → capacity → stopping → submit
   순서를 유지한다. 완료 callback은 캡처한 semaphore를 반환한다.
5. capacity만 변경하는 reconfigure도 pool/semaphore를 함께 교체한다. old generation은 종료 시
   drain하고, background repository만 닫는다. primary repository는 빌린 자원이다.
6. shutdown은 admission fence/cancel → 기존 request gate/result consumer 종료 → pools drain →
   worker repositories close 순서를 유지한다. cancel/add_done_callback/drain을 lifecycle/future lock
   안으로 옮기지 않는다.
7. app.state의 기존 schedule/wait/runtime 함수와 direct startup/shutdown hook 이름을 유지한다.
   기존 retention lifespan 및 handler 순서는 그대로 둔다.
8. 물리 closure를 보던 두 시험은 새 소유자의 실제 executor로 selector만 바꾼다. 동일한
   submit/shutdown/thread assertions는 유지하고 stale alias는 추가하지 않는다.

추가 gate: 동기 완료 callback, old/new capacity 격리, executor factory 후교체, worker repository
thread-local 재사용·별도 스레드 소유, borrower 미종료, drainage-before-close, shutdown 후 admission,
retention cancellation shielding/반복 context/startup failure, CAS loser no-enrichment.

범위 밖: 전체 FastAPI lifespan registry 재작성, retired 세대 전역 capacity 정책, aggregate bounded
shutdown, pool capture/reconfigure 사이 실패의 새로운 retry/failure 정책. 확인된 기존 동작과 잠재
결함은 결과에 분리 기록하며 추출로 해결했다고 주장하지 않는다.

## P3. Detector preset 저장 도메인 (repository 담당 소유)

파일:
- 신규 `controller/src/c2hunter_controller/_detector_preset_storage.py`
- 수정 `controller/src/c2hunter_controller/repositories.py`, `production.py`의 preset 여섯 메서드
- 신규 `controller/tests/test_detector_preset_storage.py`, `test_detector_preset_postgres.py`

단계:
1. Memory/SQLite CRUD/default/copy/missing-ID baseline 및 새 storage boundary RED.
2. plain backend별 helper로 옮긴다. facade의 lock, PostgreSQL connection capture 위치,
   public signature, initialization/state/schema는 유지한다.
3. Memory는 같은 dictionary/lock/deepcopy/insertion 순서를 유지한다.
4. SQLite는 같은 implicit transaction과 try/commit/rollback을 유지한다. `BEGIN IMMEDIATE`,
   `_put`, context manager를 새로 넣지 않는다. missing-return과 delete의 차이도 보존한다.
5. PostgreSQL은 advisory lock 112737, row-lock/SQL 순서, nested audit가 commit을 소유하지 않는
   관계를 유지한다. missing return의 commit 및 deepcopy 위치도 원본과 같게 둔다.
6. `_serialize`, `_json`, `_audit`, public get/list를 call-time에 조회하여 subclass/monkeypatch
   seam을 보존한다. static bound-method cache를 추가하지 않는다.
7. real SQLite serialization/trigger failure를 독립 raw reader로 관찰하고 transaction 종료 및
   다른 thread에서의 재사용을 검증한다.
8. 기존 `C2H_TEST_OWNED_POSTGRES_DSN` schema fixture를 재사용하여 실제 PostgreSQL의 audit
   trigger rollback, 단일 commit, 두 repository의 advisory-lock 경쟁을 실행한다. mock/skip을
   실제 PostgreSQL 통과라고 세지 않는다.

기존 gate: `test_resources_storage.py`, `test_production.py`, `test_analysis_job_api.py`,
`test_postgres_shared_connection.py`, preset API/default application 경로.

DB 검증 인프라: 부모가 cached PostgreSQL 이미지로 invocation-owned private container를 준비한다.
운영 DSN을 읽거나 사용하지 않고, 외부 공개 포트 없이 전용 Unix socket만 사용한다.
고유 이름·독립 owner token·immutable container ID·mount를 기록/재검증한다. cleanup도 해당
소유권을 증명한 자원에만 적용하며 기존 image/cache/container는 건드리지 않는다.

## P4. FlowReview와 CandidateDetail (Web 담당 소유)

파일:
- 신규 `web/src/FlowReview.tsx`, `CandidateDetail.tsx`, `candidate.ts`, `payloadSignature.ts`,
  `CandidateStatus.tsx`, `detectionLabels.ts`, `MetricValue.tsx`, `MiniChart.tsx`, `idempotencyKey.ts`
- 수정 `web/src/App.tsx`, 필요한 기존 leaf `analysis.ts`, `viewFormatting.ts`, `listData.ts`
- 신규 `web/tests/FlowReviewArchitecture.test.ts`, `CandidateDetailArchitecture.test.ts`,
  직접 mount/소유권 회귀시험 (다른 suite와 구분되는 고유 파일명)

단계:
1. 기존 App 기반 flow/detail lifecycle 시험을 baseline으로 실행한다. 독립 export/경계 RED.
2. FlowReview filter/pagination/owner lifetime/authority/retention/row/guidance를 함께 옮긴다.
   export는 실제 두 caller가 쓰는 `JobFlowReviewPanel`, `FlowReviewPanel`에 한정한다.
3. CandidateDetail route/owner/AI/enrichment/evidence 표시를 추출한다. 공유 domain types,
   status/label/metric/chart/idempotency sequence는 아래 방향 leaf로 옮긴다.
4. 8개 operation owner와 50개 presentation history를 통합하지 않는다. currentOwners ref,
   pending/pinned mutable admission, layout cleanup, evidence-reference/page membership,
   retired token, no-revival-on-ABA, late settlement와 follow-up 권한을 그대로 유지한다.
5. named-session PCAP export와 legacy-current cancellation의 차이를 유지한다. job filtered
   export의 applied filter/draft intentOwner 관계와 신원 검사도 유지한다.
6. 새 provider/fetch/XHR/QueryClient와 App 역참조를 AST negative controls로 막는다.
   `<CandidateDetailOwner key={id}>`와 auth epoch Shell key, visibility-versus-unmount를 보존한다.
7. 직접 mount characterization 및 기존 모든 flow/detail tests, 전체 Web suite/lint/build,
   관련 실제 browser suites를 실행한다.

핵심 gate: `FlowOwnerLifetime`, `FlowLabelRefresh`, `CandidateDetailNavigation`,
`CandidateDetailSelection`, `CandidateRetirementComposition`, `ResultFirstViews`, `App`,
`pcapExportLifecycle`, `accountauthPcapOwnership`, `ReanalysisTrafficSelection`,
`TrafficReanalysisLifetime`, `JobRouteIdentity`, `AnalysisHistoryArchitecture`.
Browser: candidate-detail-navigation, candidate-result-selection, candidate-retirement-composition,
workflow, console-analysis, console-refresh, view-navigation, result-first-initial-load.

## P5. 독립 리뷰와 최종 gate (부모 소유)

- 각 영역 diff와 baseline parity를 독립 검토하고 재현된 blocker는 테스트 후 보정한다.
- `docs/maintainability.md`의 책임 지도/검증 명령/잔여 범위를 갱신한다. 1차 계획은 역사적
  baseline으로 남기고 2차 계획 링크를 추가한다.
- 실제 pytest collector에 신규 tests가 포함되고 basename collision이 없는지 확인한다.
- 최종 source를 고정한 뒤 각각 `make lint`, `make build`, `make test`,
  `make test-coverage-analysis`, 실제 PostgreSQL gate, 관련 browser gate, `git diff --check`.
- 전체 시험을 시작하기 전에 실제 Go 실행 파일을 1.26.11로 명시적으로 선택하고
  `GOTOOLCHAIN=local go version`과 native producer 4개 시험을 선행한다.
- 운영 GUI 9001/LIVE capture acceptance와 private preview/DB/producer 검증은 분리해 보고한다.
  운영 서비스를 이 source-only refactor 때문에 재시작하지 않는다.
- 측정은 줄 수/책임/검증 결과를 도구로 산출한다. 성능 개선·무손실 종료·모든 저장 계층의
  분리가 완료됐다는 과장된 주장을 하지 않는다.

## 실행 결과

위에서 구체화한 P1–P5를 완료했다. 제품 코드와 시험은 최종 gate 전후 SHA-256으로
동일함을 확인했으며, 이 결과 절만 검증 종료 후 추가했다. commit/push/PR은 하지 않았다.

- P1: 공유 입력 구성과 두 adapter의 기존 차이를 보존했다. 독립 리뷰의 원본/수정본
  378개 비교에서 출력·예외·입력 변경 불일치가 없었다.
- P2: 실행기 자원 소유권을 추출하고 기존 hook/호출 시점 lookup/종료 순서를 보존했다.
  독립 회귀 234 PASS / 54 SKIP, 새 runtime statement coverage 88/88.
- P3: preset 도메인의 backend별 저장 구현을 분리했다. 독립 회귀 179 PASS / 0 SKIP,
  추가 검토 probe 5 PASS. 실제 PostgreSQL 10개 시험은 부모도 별도로 재실행해 통과했다.
- P4: FlowReview/CandidateDetail과 공유 leaf를 분리했다. 독립 회귀 332 PASS,
  원래 App의 139개 선언에 대한 source/compiled-JSX parity를 확인했다.
- 네 영역 모두 독립 리뷰에서 이번 추출의 blocker 없이 승인됐다.

최종 통합 검증:

- `make test`: exit 0. Python 12,110 PASS / 1,397 SKIP, worker 34 PASS,
  Web 5,356 PASS / 2 SKIP, Go/tools 통과, deterministic scenario 15개 생성.
- `make lint`, `make build`, `git diff --check`: 모두 통과.
- `make test-coverage-analysis`: 전체 analysis 92.65%, detector 묶음 95.31%.
- 명시한 browser 8개 suite: 72 PASS. private preview는 시험 종료 후 내려갔다.
- 검증용 PostgreSQL은 잔여 fixture schema/다른 client가 없음을 확인한 뒤,
  생성 receipt와 immutable ID/owner label을 재검증하여 제거하고 부재를 확인했다.
- 원본 미추적 파일은 변경 범위에 포함하지 않았다. build는 별도 Compose project 이름을
  사용했으며 운영 서비스 재시작, GUI 9001 또는 LIVE capture 검증은 수행하지 않았다.

주요 파일 크기: `App.tsx` 2,166→1,310줄, Controller `jobs.py` 319→262줄,
Worker `analysis.py` 150→92줄, Controller `app.py` 5,673→5,592줄.
이는 책임 이동의 결과이지 전체 코드량이나 성능 개선 주장과 같지 않다.

남은 제약: Web의 native-capability fixture 2개 SKIP, 기존 bundle 크기 경고가 남아 있다.
retired pool 제출 실패와 첫 worker-repository close 오류의 후속 close 중단은 독립 비교에서
원본/수정본 모두 재현됐다. executor 생성 실패 시 설정과 runtime이 달라지는 기존 동작도
보존했다. 종료 시간 상한, 실패 복구 정책 및 나머지 저장 도메인 분리는 이번 완료 범위가 아니다.

상세 명령 출력/해시/DB cleanup receipt는 작업 당시 scratch 경로
`/home/piecer/.hermes/cache/scratch/c2h-maint-p2-dpc4hr7a/`에 저장했다.
이 경로는 임시 검증 증거이며 영구 보관이나 운영 배포 증거로 간주하지 않는다.

PR #24 병합 이후의 저장 도메인/lifespan/실패 처리 후속 작업은
[3차 실행 계획](2026-12-08_174249-maintainability-phase3.md)에서 추적한다.
위 결과와 잔여 제약은 2차 검증 당시의 기록이다.
