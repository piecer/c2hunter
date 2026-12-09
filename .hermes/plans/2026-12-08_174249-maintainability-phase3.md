# C2Hunter 유지보수성 3차 실행 계획

기준: PR #24가 병합된 master `819c642d4360197b1e62eabaaf20ea710cd74997`.
작업 브랜치: `refactor/maintainability-phase3`.
고정 비교본: `/home/piecer/.hermes/cache/scratch/c2hunter-maintainability-phase3-gx6qqr0i/baseline`.

## 목표

2차 이후 남은 Controller 저장 도메인과 application lifespan을 독립적인 책임으로 구성한다.
2차에서 보존했던 enrichment 실패 경로는 순수 추출과 구분하여, 실패 계약을 먼저 고정하고
회귀시험으로 보정한다. 완료된 공통 C2 입력과 Web feature 추출을 다시 수행하지 않는다.

## 범위 확정 절차

- 병합된 tracked 소스에서 세 영역을 독립적으로 읽고, 기존 시험과 실제 호출자를 추적한다.
- 저장 도메인의 다음 cohesive slice, lifespan migration의 물리적 시험 selector 변경,
  runtime 실패 처리의 정확한 동작 변경을 확정한 후 아래 단계별 구현을 시작한다.
- 추출만으로 복구 정책이 생겼다고 표현하지 않는다. 기존 동작과 의도적으로 고칠 동작을
  원본 비교 결과와 별도 RED→GREEN 결과로 나눠 기록한다.

독립 검토에서 원본의 세 가지 오류와 추가 admission/callback 경쟁, 부분 startup 자원 누수를
재현했다. 3차는 T1의 실패 계약 보정, T2의 candidate-workflow 저장 추출, T3의 실제 explicit
lifespan 전환으로 확정한다. T1/T2는 소유 파일을 나눠 진행하고, T3의 app/shared fixture 편집은
T1이 해당 파일을 인계한 뒤 진행한다. 세 작업 모두 별도의 독립 리뷰를 받는다.

## 공통 제약

- 기존 미추적 파일 35개, `.env`/credential, 운영 서비스/데이터를 읽거나 수정하지 않는다.
- commit/push/PR 및 운영 재시작·배포는 이번 요청에 포함하지 않는다.
- 새 generic CRUD framework, 거대한 dependency container, 새 transport, 의존성 업데이트,
  SQL/schema·탐지 정책·UI 디자인·coverage 기준 변경을 하지 않는다.
- 기존 파일은 V4A patch, 새 파일은 write_file로 작성한다.
- 원본 characterization → 실제 RED → 최소 수정 → GREEN → 기존 소비자 회귀를 수직으로 진행한다.
- 작업자가 겹치는 `app.py`는 부모가 최종 조립을 소유하거나 명시한 구간을 순차 인계한다.
- 임시 비교/probe는 baseline 바깥 scratch에 보관하여 product pytest 수집에 섞이지 않게 한다.

## T1. Enrichment 오류 처리와 소유권

대상: `controller/src/c2hunter_controller/candidate_enrichment_runtime.py`,
`app.py`의 integration settings/scheduling 연결,
`controller/tests/test_candidate_enrichment_runtime.py` 및 관련 HTTP/settings 회귀.

1. 원본의 retired-pool submit, executor factory 실패, 첫 repository close 오류를 재현한다.
2. 제출과 재설정의 선형화 지점, pending 저장과 capacity의 소유권을 명시한다.
3. 제출 실패 시 permit을 회수하고 pending을 영구 성공/진행 중으로 오인하지 않게 한다.
   무조건 재시도하거나 같은 provider 작업을 중복 실행하지 않는다.
4. 재설정 준비 실패로 기존 정상 runtime을 잃거나 설정만 변경되는 경로를 막는다.
5. 하나의 background repository close 실패가 다른 소유 자원의 close를 생략하지 않게 한다.
   borrowed primary repository는 닫지 않고, 오류를 성공으로 숨기지 않는다.
6. 동기 callback/cancel, stop과 제출 overlap, old/new capacity, 후교체 factory/wait 및
   persistence 오류를 event/barrier로 검증한다. 같은 스레드의 RLock 재진입은 lock 해제 증거가 아니다.

확정 실패 계약:
- generation 선택은 pending 저장 후이며, submit/Future 등록과 stop/reconfigure fence를
  하나의 admission 소유권으로 연결한다. callback 설치를 포함한 in-flight admission이 끝나기
  전에 drain이 완료됐다고 반환하지 않는다. callback/저장/cancel은 lifecycle/future lock 밖이다.
- 실제 ThreadPoolExecutor는 enqueue 후 Thread.start에서 실패할 수 있다. 반환되지 않은
  작업이 나중에 provider를 실행하거나 이미 실행 중인 작업의 permit을 조기 반환하지 않도록
  single-settlement ticket으로 구분한다. inline executor를 교착시키는 submit-return 대기 gate는
  넣지 않는다. 실패를 한 번만 처리하며 secondary 저장 오류가 primary submit 오류를 가리지 않는다.
- 같은 app의 settings 변경은 prepare → CAS-save → publish를 직렬화하고 stop과 조정한다.
  factory 실패는 저장 전 발생하며 CAS/save 실패는 사용하지 않은 staging만 폐기한다.
  publish 후 retirement 오류를 precommit 실패처럼 되돌리지 않는다.
- 모든 pool join을 시도하되 quiescence가 불명확한 worker가 있으면 repository를 닫지 않는다.
  quiescence 이후 소유 repository close를 lock 밖에서 모두 한 번씩 시도하고 원래 오류를 보존한다.
  cancellation callback 실패는 Future가 삼킨 채 사라지지 않고 owner가 관측할 수 있어야 한다.
- 독립 리뷰가 재현한 configure retirement/stop cancellation의 오류 기록 tail도 완료 판정에
  포함한다. 이미 수락한 작업은 fence snapshot부터 최종 error publication까지 추적하며,
  그 사이 동시 drain이 성공으로 빠져나가지 않게 한다. 동일한 cancel/retire를 호출하는
  drain-vs-drain/submit 실패 경로도 함께 검증한다. 이는 use-after-close 재현이 아니라
  false-success 오류 가시성 보정이며, callback 동안 owner lock을 잡는 방식으로 해결하지 않는다.
- 저장 후 응답 유실, cross-process 설정 동기화, 임의 비동기 예외, worker의 모든 persistence
  실패에 대한 durable 복구는 이 계약에 포함하지 않는다. DB 오류 중 no-PENDING을 보장하지 않는다.

범위 밖: 임의 provider 강제 종료, 프로세스 격리, 세대 통합 global capacity 재설계,
전체 shutdown 시간 상한. 이들은 새 정책과 더 큰 운영 계약이 필요하다.

## T2. 다음 저장 도메인 추출

대상: `controller/src/c2hunter_controller/repositories.py`, `production.py`,
선정한 cohesive domain의 새 저장 module 및 backend별 경계/회귀시험.

1. Memory/SQLite/PostgreSQL의 동일 domain 메서드, schema/serialization/audit/transaction 및
   실제 API caller를 매핑한다. getter만 옮기거나 domain 여러 개를 utils로 합치지 않는다.
2. 원본에서 CRUD/missing-ID/copy/order/fault semantics를 characterization한다.
3. 앱 부팅이 필요 없는 새 경계의 RED를 확인하고 backend별로 한 slice씩 추출한다.
4. facade lock, connection capture, SQL 순서, caller-owned transaction 및 call-time
   `_serialize`/`_json`/`_audit`/public get/list lookup을 보존한다.
5. 실제 SQLite의 late serialization/audit failure를 독립 raw reader로 관찰하고 재사용을 검증한다.
6. invocation-owned PostgreSQL에서 실제 rollback/commit/lock 경계를 확인한다.
   기존 private PG는 종료됐으므로 재사용하지 않고 이번 실행 소유 자원을 새로 만든다.

확정 domain: candidate-workflow. 신규 `_candidate_workflow_storage.py`와
`test_candidate_workflow_extraction.py`, `test_candidate_workflow_postgres.py`를 만든다.
각 adapter의 다음 13개 public 메서드를 대상으로 31개 substantive 구현과 private helper 세 개를
옮기며, 기존 `_put` 한 줄 delegate 여덟 개는 그대로 둔다.

- `update_candidate`, `delete_candidate`
- `save_candidate_decision`, `list_candidate_decisions`
- `save_candidate_action`, `list_candidate_actions`
- `save_candidate_ti_lookup`, `list_candidate_ti_lookups`
- `save_candidate_misp_action`, `claim_candidate_misp_action`, `list_candidate_misp_actions`
- `list_candidate_workflow_records`, `candidate_workflow_counts`

`_valid_candidate_decision_record`, `_candidate_workflow_counts_from_records`,
`_lock_candidate_parent_first`는 기존 re-export/delegator seam을 유지한다.
PG의 job-first → candidate-lock → owner 재조회, borrowed `_shared_cursor`, backend별
merge/order/validation 차이, SQLite MISP claim 오류의 caller-owned rollback을 그대로 둔다.
후보 replacement/page/ref/general query, publication, job deletion, schema, integration settings는 제외한다.
기존 workflow/fencing/fencing-races/SQLite visibility/Postgres shared-reader/publication/enrichment
시험과 실제 PG parent fence·동시 claim·trigger rollback을 확인한다.

## T3. 명시적인 Controller lifespan 조립

대상: `controller/src/c2hunter_controller/app.py`, `auth_retention.py`,
새 application lifespan 모듈 및 기존 lifecycle/retention/investigation 시험.

1. 모든 startup/shutdown hook과 child-router lifespan, 직접 fixture 호출을 목록화한다.
2. 설치된 FastAPI/Starlette와 기존 auth retention context의 시작·종료·취소·상태 전달을 확인한다.
3. application 자원의 조립과 lifespan 수행을 명시적 경계로 만든다. legacy registry를
   다른 이름의 임의 callback bag으로 옮기는 것만으로 migration 완료라고 하지 않는다.
4. 정상 종료 순서와 retention의 cancellation shielding을 보존한다. 부분 startup 실패에서도
   이미 획득한 소유 자원이 정리되고 원래 실패가 보존되도록 계약화한다.
5. private closure selector가 바뀌는 시험은 실제 새 owner에만 재연결하며, thread/submit/
   cancellation/borrower 보존 assertion을 완화하지 않는다.
6. 반복 TestClient context, 실제 ASGI lifespan, startup 실패와 shutdown 중 반복 취소를 실행한다.

확정 조립: 새 `app_lifespan.py`에 `ResultConsumerRuntime`, `InvestigationLifecycle`,
`ControllerLifecycle`, `controller_lifespan`을 둔다. `FastAPI(lifespan=controller_lifespan)`은
router include 전에 설치한다. `auth_retention.py`의 binder는 `AuditRetentionLifecycle`으로
대체하되 `AuditRetention`의 native callback/shielding 알고리즘은 유지한다.

독립 owner-stage 리뷰에서 원본 `AuditRetention.start`의 cancellation cleanup이 첫 취소를
두 번째 취소 또는 diagnostic 오류로 바꾸는 경로를 실제 자원 probe 두 개로 확인했다.
이는 callback 누수 재현이 아니라 강화된 예외 보존 계약의 누락이다. 필요하다면 이 메서드의
취소 unwind만 최소 보정하며, SQL single-flight/stop·run/shielding 알고리즘과 generation
교체 규칙은 그대로 둔다. 첫 예외 object/message와 rescue 전 정리를 각각 RED→GREEN으로
검증하고 기존 retention/binder 소비자도 재실행한다. 단순 동일 메시지 비교로 통과시키지 않는다.

- 시작: local AI → investigation → local analysis → ordinary result consumer → retention first pass.
- 종료: retention → local AI → investigation → baseline transport → local analysis →
  enrichment stop/gate cancel/consumer stop·join/enrichment drain.
- legacy handler 등록/리스트 replay/`_startup`·`_shutdown` 호출은 없앤다. 기존 순서를 임의의
  LIFO로 바꾸지 않는다. original app.state 및 call-time factory/wait/type lookup은 유지한다.
- 실패한 start 전 cleanup 책임을 설정하고 constructor-owned 자원도 정리한다. investigation의
  partial-start 자체 close는 한 번만 시도하며 false-drain 상태/원래 오류를 보존한다.
- 한 cleanup future를 보유해 반복 cancellation에도 controller-owned 종료 전체를 기다린다.
  arbitrary included-router context는 다른 task로 넘기지 않고 enter/exit task와 state를 보존한다.
- 반복 retention context는 전체 application restart 지원이 아니다. terminal 자원을 임의 초기화하거나
  교체해 원래 지원하지 않던 production restart를 지원하는 것처럼 만들지 않는다.

물리 selector 재연결 대상은 기존 runtime/API 시험 두 개와
`test_sqlite_publication_review_regressions.py`, `test_account_auth_retention_lifespan.py`,
`test_account_auth_retention_runtime.py`, `test_ai_investigation_supervisor_start_ownership.py`,
`test_baseline_http_protocol.py`다. 마지막 standalone fixture는 자체 작은 transport lifespan을 쓴다.
T1이 추가한 `test_candidate_enrichment_failures.py`의 application fixture도 같은 실제 owner로
재연결한다. Runtime 완료 판정 회귀는 별도 `test_candidate_enrichment_completion.py`에서 다룬다.
동일 fault가 실제로 발생했는지, 정확한 오류/취소·close 횟수·실제 join·borrower 생존·rescue 전
정리를 계속 단언한다. empty legacy registry/부분 startup 실패/included-router task·state 시험을 추가한다.

## T4. 독립 리뷰와 가이드

- 세 영역의 구현은 해당 구현자가 아닌 reviewer가 source/계약/테스트를 확인한다.
- 순수 이동 parity와 의도적인 실패 복구 정책 변경을 분리한다.
- `docs/maintainability.md`의 소유권 지도, 확장 위치, 검증 명령, 해결/미해결 제약을 갱신한다.
- 2차 계획은 당시 결과를 유지하고 후속 계획 링크만 추가한다.

## T5. 최종 검증

- 최종 source hash를 고정하고 `make lint`, `make build`, `make test`, `git diff --check`.
- Controller 새 모듈의 직접 coverage와 기존 lifecycle/auth/API/저장/worker 회귀.
- 실제 private PostgreSQL gate와 기존 browser 경로 smoke. 운영 GUI9001/LIVE acceptance와 구분한다.
- Go는 실제 1.26.11 toolchain 경로를 선택하고 `GOTOOLCHAIN=local go version`을 확인한다.
- Build는 별도 Compose project 이름과 scratch tarball 출력으로 caller artifact tag를 보존한다.
- PG는 cached image의 immutable ID로만 생성하고 공개 포트 없이 전용 Unix socket을 사용한다.
  생성 receipt/owner token/immutable container ID/mount를 기록하고, final readiness 뒤 시험한다.
  종료 전 소유권을 재확인하고 정확한 자원의 제거 후 부재를 readback한다.
- source/probe/fixture/환경 실패와 product regression을 구분한다. 미실행 시험을 통과로 세지 않는다.

## 실행 결과

구체화한 T1–T5를 완료했다. 최종 gate 전후 작업 파일 23개의 SHA-256이 일치했으며,
이 결과 절만 전체 검증 종료 후 추가했다. 제품 코드/시험은 그 사이 변경하지 않았다.
브랜치는 `refactor/maintainability-phase3`; 검증 종료 시점에 commit/push/PR은 수행하지 않았다.

- T1: admission·prepare/CAS/publish·취소·정리 소유권과 실패 처리를 구현했다.
  독립 리뷰에서 발견된 오류 기록 tail과 native join 중 late cancellation을 두 번의 제한된
  보정으로 닫았다. 최종 독립 고정 비교본 시험 144 PASS / 0 SKIP, parent의 완료 회귀 24 PASS.
  설정/API 별도 독립 검증은 69 PASS이며 실제 소유 PostgreSQL probe 다섯 개를 포함한다.
- T2: candidate-workflow의 31개 substantive 구현과 private helper 세 개를 추출했다.
  backend별 13개 메서드와 기존 delegate 여덟 개를 보존하고, 비대상 메서드 716개 및 SQL의
  source/AST 보존을 확인했다. 독립 시험 306 PASS / 17 backend 비적용 SKIP,
  독립 native probe는 원본과 수정본 각각 7 PASS. 저장 동작 차이를 임의로 통일하지 않았다.
- T3: 실제 app을 명시적 lifespan에 연결하고 legacy 등록/binder/replay를 제거했다.
  취소 중 첫 예외 보존 결함은 최소 native-start unwind 수정으로 닫았다. 실제 ASGI/router/
  fixture 이관 최종 독립 검증 200 PASS / 0 SKIP. 기존 T1 failure assertion 169개는 보존됐다.
- 세 영역 최종 독립 리뷰 모두 승인됐으며, 가이드에 소유권·확장 지점·잔여 범위를 반영했다.

최종 parent 검증:

- `make test`: exit 0. Python 12,271 PASS / 1,441 SKIP, worker 34 PASS,
  Web 5,356 PASS / 2 SKIP(144 files), Go/tools 통과, deterministic scenario 15개 생성.
- `make lint`, `make build`, `git diff --check`: 통과. 기존 coverage/security 기준을 낮추지 않았다.
- lifecycle 3개 모듈의 직접 coverage gate: 203 PASS, statement coverage 99.02%.
  `app_lifespan.py` 184/184, `auth_retention.py` 117/120, enrichment runtime 307/310.
- 관련 browser 9개 suite: 77 PASS. fixture/preview 시험이지 운영 GUI 검증은 아니다.
- 최종 저장소/실제 PostgreSQL/retention 묶음: 98 PASS / 0 SKIP. Memory/SQLite 및 delegation
  controls도 포함된 묶음이므로 98개 모두를 native PG 사례라고 세지 않는다.
- 같은 real-Uvicorn loopback probe를 원본/최종 소스에 적용했다. 정상 경로의 401/200 응답과
  설정 저장·실제 worker 실행은 유지했다. 시작 실패 시 원본에 남던 worker 한 개와 baseline
  transport는 수정본에서 rescue 전에 모두 정리됐다. borrowed primary/auth store는 살아 있다.
- 빌드한 controller image도 network-none/read-only/non-root 임시 container에서 같은 정상/
  시작 실패 두 사례를 통과했다. 변경된 controller product source 일곱 개의 해시를 확인했다.
  실제 image runtime은 FastAPI 0.139.2 / Starlette 1.10.0 / AnyIO 4.16.0 / Uvicorn 0.35.0이다.
  host venv의 전체 시험과 이 image smoke는 별도 범위이며, 의존성 pinning을 변경하지 않았다.
- 검증 container와 PG는 생성 receipt/immutable ID/owner label/mount를 재확인해 제거하고
  부재를 readback했다. PG의 잔여 fixture schema/database/role/다른 client는 제거 전 모두 0이었다.
  image에서 상속된 Compose label은 immutable image의 label과 명시적 owner label을 합쳐 검증했다.

크기 기록: app.py 5,592→5,563줄, auth_retention.py 191→164줄,
repositories.py 7,786→7,518줄, production.py 7,738→7,555줄.
Enrichment runtime은 명시적 ticket/failure/정리 계약 때문에 139→434줄로 늘었다.
줄 수 감소나 성능 개선을 전체 품질의 대리 지표로 주장하지 않는다.

원래 미추적 파일 35개와 운영 서비스는 작업 범위에서 제외했다. 운영 GUI9001/LIVE capture,
전체 production restart, 강제 종료/전역 종료 상한, cross-process/crash/worker persistence 복구,
나머지 저장 도메인의 분리는 완료한 것으로 표시하지 않는다. 기존 bundle 경고 및 Web의
native-capability fixture 미설정 두 SKIP도 남아 있다.

실행 명령·원본 실패·보정·해시·최종 출력과 cleanup receipt는 작업 당시
`/home/piecer/.hermes/cache/scratch/c2hunter-maintainability-phase3-gx6qqr0i/` 및 연결된
독립 리뷰 scratch에 기록했다. scratch는 임시 증거이며 영구 보관이나 운영 배포 증거가 아니다.

## 후속 실행

3차에서 제외한 후보 결과 replacement/page/ref/general query/set 저장 책임은
[후보 결과 저장·조회 실행 계획](2026-12-08_224832-candidate-result-storage.md)에서 별도 순수 추출로
진행한다. 위 3차 검증 결과를 새 추출의 실행 결과로 재사용하지 않는다.
