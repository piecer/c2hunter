# 후보 결과 저장·조회 도메인 분리

기준: PR #25 병합 master `9275d6a3d3f78afb2c4f16575248aa60c624f97e`.
브랜치: `refactor/candidate-result-storage`.
원본: `/home/piecer/.hermes/cache/scratch/c2hunter-candidate-result-4xm5i8sd/baseline`.

## 목표와 경계

후보 결과의 저장·교체·조회 책임을 `_candidate_result_storage.py`로 분리한다.
기존 Memory/SQLite/PostgreSQL public facade는 유지하며, 동작을 바꾸는 최적화/정규화가 아니다.

대상은 각 backend의 다음 일곱 메서드다.

- `save_candidates`
- `get_candidates`
- `get_candidate`
- `query_candidates`
- `query_candidate_page`
- `query_candidate_refs`
- `list_candidate_sets`

SQLite/PostgreSQL의 `_candidate_query_parts` 구현도 같은 domain에 옮기되 기존 staticmethod와
call-time override/delegation seam은 유지한다. Protocol의 선언과 공개 signature는 변경하지 않는다.

수정: `controller/src/c2hunter_controller/repositories.py`, `production.py`의 위 메서드/import만.
신규: `controller/src/c2hunter_controller/_candidate_result_storage.py`,
`controller/tests/test_candidate_result_storage.py`, `test_candidate_result_postgres.py`.
문서: 이 계획, `docs/maintainability.md`, 이전 3차 계획의 후속 링크.

제외: `complete_job_with_candidates` 등 publication/CAS/ACK, job 삭제, schema/migration/index,
workflow 쓰기/집계, provider/lifespan/runtime, API/탐지/UI/기본값 및 dependency 변경.
기존 미추적 항목 35개, 운영 `.env`/credential/데이터/서비스는 읽거나 수정하지 않는다.
commit/push/PR/배포/운영 재시작은 이번 요청에 포함하지 않는다.

## 보존 계약

- Memory의 parent 검사, deep copy, insertion/list 순서 및 get-missing 결과를 그대로 둔다.
- SQLite `BEGIN IMMEDIATE`, parent 검사 → DELETE → INSERT, commit/rollback 및 JSON materialization
  전체를 덮는 기존 writer/reader lock 범위를 보존한다. SQL이나 transaction 정책을 새로 만들지 않는다.
- PostgreSQL의 save 전 connection capture, job `FOR UPDATE`, audit, commit/rollback 순서를 유지한다.
  Reader는 기존 `_shared_cursor`를 통해 caller-owned transaction을 빌린다.
- Clause/sort 검증과 cursor 획득의 상대 순서, copy/JSON 변환/오류 발생 시점을 유지한다.
  Facade의 기존 lock은 가능한 그대로 두며, 계산 prelude를 lock/cursor 안으로 끌어들이지 않는다.
  Context 위치를 옮겨야 한다면 동일 owner와 동일 시점임을 AST·실행으로 증명한다.
- `_serialize`, `_json`, `_shared_cursor`, `query_candidates`, `_candidate_query_parts`와 실제 사용 중인
  monkeypatch seam은 호출 시점에 조회한다. 관련 caller/tests를 추적하고 미리 bound method를 캐시하지 않는다.
- IP별 묶음, 최신 대표 후보, occurrence/duplicate count, 필터, page/total/ref 의미를 보존한다.
  기존 Memory/SQL의 동점 정렬, NULL/누락·변환·중복 ID 처리 차이를 임의로 통일하지 않는다.
  SQLite 일반 query의 JSON 필드와 page/ref의 indexed-column 사용도 그대로 둔다.
- Helper는 새 connection/lock/pool/framework를 만들지 않고 기존 repository의 자원을 빌린다.
  Runtime의 app/repositories/production 역수입 없이 직접 import 가능해야 한다.

## 실행 순서

1. 원본의 관련 기존 시험과 추가 characterization을 실행한다. 이름이 비슷한 테스트를 추측하지 않는다.
2. 독립 module/import boundary 및 실제 facade delegation RED를 먼저 관측한다.
3. Memory → SQLite → PostgreSQL 순으로 수직 RED→GREEN slice를 구현한다.
4. Native SQLite에서 late serialization/constraint/commit 실패, 독립 raw reader 관찰, writer 재사용,
   같은 facade reader의 lock-held materialization 및 호출 시점 hook을 검증한다.
5. 새 invocation-owned PostgreSQL에서 parent fencing, borrowed transaction, late audit/commit fault,
   lock 경쟁과 결과 readback을 검증한다. 기존 schema fixture와 H2H3 fixture 형식을 읽고 사용한다.
6. Helper AST를 원래 facade에 재삽입하여 대상·비대상 method, SQL literal/parameter 순서,
   기본값/decorator/context 순서가 원본과 같은지 확인한다. Probe와 원본 snapshot은 보존한다.
7. 별도 reviewer가 소스와 기존 API/publication/workflow 소비자, 실제 SQLite/PG 결과를 재검증한다.
   Scope 밖의 기존 차이/한계는 extraction regression과 구분한다.
8. 가이드와 후속 상태를 갱신한 뒤 source를 고정하고 canonical 검증을 실행한다.

## 검증

- 관련 기존 candidate read/selection/limit/fencing/reader visibility/workflow/publication/API 및
  PostgreSQL shared-connection 시험을 선택하고, 실행 명령과 정확한 collector 결과를 기록한다.
- 새 helper 직접 coverage와 구조/negative-control 시험. 기존 gate/coverage/deadline을 낮추지 않는다.
- 최종 `make test`, `make lint`, `make build`, 관련 browser candidate/workflow/navigation smoke,
  실제 private PostgreSQL gate, `git diff --check`.
- Go는 실제 1.26.11 toolchain을 선택해 확인한다. Build는 별도 Compose project와 scratch 출력 사용.
- Private PostgreSQL은 검증된 cached immutable image, 전용 Unix socket, network-none/tmpfs로만
  생성한다. 성공한 create receipt/ID/독립 owner/mount를 검증하고 final initialization 이후 접속한다.
  마지막 fixture 정리 후 정확한 소유 container 제거와 부재를 확인한다. 운영 DB는 사용하지 않는다.
- 로컬/fixture 검증과 GUI9001/LIVE 운영 acceptance를 구분한다. 이 작업에서 운영 서비스는 재시작하지 않는다.

## 완료 결과 — 2026-12-09 KST

위 실행 범위를 완료했다. 수정 대상은 기존 파일 4개와 신규 파일 4개이며, commit/push/PR은
수행하지 않았다. API/탐지/UI, schema, publication/CAS/ACK, job 삭제 정책은 바꾸지 않았다.

### 구현과 원본 보존

- Memory/SQLite/PostgreSQL의 public 메서드 21개와 SQL static helper 2개를 분리했다.
  `repositories.py`는 7,518→7,394줄, `production.py`는 7,555→7,446줄이며 새 helper는 495줄이다.
  전체 코드량 축소나 성능 향상이 아니라 저장 도메인의 책임 경계 분리가 목적이다.
- 기존 facade-global `deepcopy`, `datetime`/`UTC`는 필요한 사용 시점의 lazy callback으로 조회한다.
  query/serializer callback이 중간에 이를 바꾸는 경로와 기존 owner/cursor/lock 시점을 보존했다.
- 대상 메서드 23개의 역방향 AST 복원 및 복원된 전체 facade AST가 원본과 일치했다.
  구현자 검증의 mutation control 8개와 독립 검증의 control 4개도 의도한 변경을 거부했다.
- backend 순서별 8개 RED를 관측한 후 GREEN으로 전환했다. 새 시험 111개 통과,
  원본 characterization 87개 통과, helper statement coverage 196/196(100%)를 확인했다.
  이 수치를 exhaustive branch/path 검증으로 해석하지 않는다.

### 실행 검증

| 검증 | 결과 |
|---|---|
| `make test` | exit 0. Python 12,321 passed / 1,502 skipped, worker 34 passed, Web 5,356 passed / 2 skipped |
| 같은 `make test`의 Go/tools/generator | Go package gate 통과(cache 사용), tools 통과, deterministic scenario 15개 생성 |
| `make lint` | exit 0. Ruff/format/mypy/ESLint/Go 및 security gate 통과 |
| `make build` | exit 0. 별도 Compose project, `/dev/null` env-file과 비밀 아닌 build-only placeholder 사용 |
| 관련 browser suite 5개 | 50 passed; fixture-backed preview 검증이며 운영 GUI acceptance가 아님 |
| 부모의 저장소 회귀 12개 파일 | 486 passed / 17 backend 비적용 skips. PostgreSQL fixture 부재 skip 없음 |
| 구현자의 기존 회귀 19개 파일 | 513 passed / 24 backend 비적용 skips. 원본도 같은 multiset 확인 |
| 독립 source/consumer 리뷰 | 126 passed / 10 skips, 142 passed / 3 skips; 추가 differential 49개씩 양쪽 통과 |
| 독립 Memory/SQLite 재실행 | 기존 characterization 30개가 원본과 정확히 일치 |
| 독립 native PostgreSQL | 63개 사례를 원본/수정본 각각 실행, 126 PASS / 0 skip / 차이 0 |
| 실제 빌드 이미지 | non-root uid 65532, network-none/read-only에서 모듈 hash 3개와 Memory/SQLite 7개 API 실행 확인 |

기본 `make test`의 환경/선택형 및 backend 비적용 skip을 통과로 계산하지 않았다. 이번 범위의
native PostgreSQL은 위 별도 소유 DB에서 실행했다. 독립 source 리뷰는 PG driver double과
native PostgreSQL을 명시적으로 구분한다. 기존 Web native-capability fixture 2개 skip,
Web chunk 크기 경고와 기존 deprecation 경고도 남아 있다.

### 독립 리뷰와 실패 경로

두 리뷰 모두 blocking regression 없이 승인했다. SQL 값/parameter 순서, late hook,
reader의 borrowed transaction, parent deletion COMMIT/ROLLBACK의 실제 engine lock 대기,
late row/audit JSON·clock·trigger 오류, deferred-COMMIT refusal, raw durable readback과
오류 후 재사용을 확인했다. native 비교에서 달라야 하는 PID만 검증 후 정규화했다.

호출 시점·변환·동점 정렬·누락 값 등의 기존 backend 차이는 그대로다. SQLite nested
`BEGIN IMMEDIATE` 실패가 caller 작업도 rollback하는 기존 동작이나 다중 연결 snapshot
보장은 이번 순수 추출의 개선 대상으로 주장하지 않는다. 독립 리뷰의 추가 hostile-value/
per-row serializer/late UTC/prelude-failure probe를 유지보수 시험으로 승격하는 것은
nonblocking 보강 제안으로 남겼다.

검증 harness의 conftest/origin 및 worker PYTHONPATH 오류는 제품 실패와 분리해 기록하고
수정된 실제 실행으로 확인했다. 초기 PostgreSQL RED traceback에 전용 테스트 접속문자열이
표시되어 후속 runner 출력을 마스킹했다. 독립 리뷰의 초기 넓은 검색에 제외 대상 backup
snippet이 노출됐으나 분석 근거로 사용하지 않았고 이후 exact tracked path로 제한했다.
해당 파일이나 운영 `.env`/서비스/데이터를 수정하지 않았다.

### 자원 정리·증거 범위

- PostgreSQL 제거 전에 잔류 test schema/public table/다른 client/추가 DB·role이 모두 0임을
  readback했다. successful-create receipt/immutable ID/owner/mount/network를 재검증한 뒤
  그 container만 제거하고 정확한 ID의 부재를 확인했다. 빌드-image probe container도 정리했다.
- 검증 소스 8개를 고정하고 모든 부모 gate 시작/종료에 hash를 비교했다. 최종 결과 기록 이후에는
  이 계획 문서만 바뀌며 실행 코드·시험과 나머지 문서는 검증본 그대로다.
- 실행 로그/receipt/원본과 연결된 독립 리뷰 증거는
  `/home/piecer/.hermes/cache/scratch/c2hunter-candidate-result-4xm5i8sd/`에 기록했다.
  scratch는 임시 증거이지 영구 보관이나 배포 증거가 아니다. 운영 GUI9001↔worker↔LIVE 경로를
  실행하거나 운영 서비스를 재시작하지 않았다.
- 남은 구조 개선은 job publication/삭제, capture/artifact/export, sensor 등 별도 도메인이다.
