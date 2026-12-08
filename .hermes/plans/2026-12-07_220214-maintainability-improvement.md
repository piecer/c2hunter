# C2Hunter 유지보수성 개선 실행 계획

기준 커밋: `e5b848c8fac46858be52c19ab62f4e24670ca8ed` (`master`)
작성일: 2026-12-07 (KST)
요청: 유지보수성 진단 → 개선 계획 → 계획에 따른 실제 구현과 검증.

## 목표와 범위

변경 이유가 다른 코드를 분리하고, 앱 부팅 없이 핵심 규칙을 시험하며, 구조적 회귀를 자동 검출한다. API·탐지 정책·UI·저장 계약을 바꾸는 재설계가 아니다. 파일 크기는 진단 근거이지 품질 점수나 강제 상한이 아니다.

구조: Controller의 조립/HTTP 경계에서 후보 read model, dashboard read model, C2 결과 admission을 분리한다. Analysis는 표준 라이브러리만 의존하는 현재 방향을 유지한다. Web은 기존 provider와 transport를 그대로 사용하면서 분석 이력이라는 기능 경계를 추출한다.
기술: Python 3.12/FastAPI, Go sensor, TypeScript/React/TanStack Query, pytest/Vitest/Playwright, Make.

## 기준선과 진단 근거

직접 확인한 코드 및 AST 기준:

| 대상 | 현재 측정 | 유지보수상 원인 |
|---|---:|---|
| `controller/src/c2hunter_controller/app.py` | 6,293줄; 함수 정의 184개 | HTTP 구성에 후보 read model, dashboard 계산, worker admission까지 결합 |
| `create_app` | 5,292줄 | 중첩 callback이 규칙 검증과 runtime mutation을 함께 소유 |
| `production.py` / `repositories.py` | 7,839 / 7,868줄 | 여러 저장 책임 집중. 이번에는 transaction 경계를 바꾸지 않음 |
| `web/src/App.tsx` | 2,258줄, 264,593 bytes | 화면, 공유 타입, formatting, URL 상태, mutation이 같은 모듈에 위치 |
| `analysis/src/c2hunter_analysis/detectors.py` | 1,404줄 | 여러 detector family와 공유 helper/registry가 결합 |
| `analysis/src/c2hunter_analysis/scoring.py:61` | `score_candidates` 155줄 | 가중치, 정책 감점, volume cap, candidate 조립을 한 함수가 수행 |

대상 경로:
- `app.py:314–667`: 후보 projection/TI/workflow/filter/sort.
- `app.py:675–934`: UTC 시간 및 dashboard 집계.
- `app.py:2984–3047`: durable C2 후보 선택/metadata 검증/안정 ID 생성.
- `App.tsx:662–734`: 분석 이력 조회, URL 필터, 수정/삭제와 결과 요약.
- `detectors.py:272–523`: 비콘 family와 공통 stream 계산.

기준선 실행:
- `make lint`: PASS (Ruff, format, mypy, ESLint, Go vet, security selection/gosec 포함).
- 관련 Python 6개 파일: 116 PASS. 기존 FastAPI/httpx deprecation 경고 존재.
- 관련 Web 5개 파일: 51 PASS.
- 최초 Python baseline 명령은 존재하지 않는 test 파일명을 포함해 collection 전에 실패했으며, 실제 파일명 확인 후 위 116개를 실행했다. 이를 제품 실패로 분류하지 않는다.
- 전체 baseline test/build는 실행하지 않았다. 최종 전체 gate와 구분한다.

## 보존 계약과 작업 규칙

- 기존 미추적 파일 35개와 운영 설정/데이터/서비스를 변경하지 않는다.
- commit/push/deploy/service restart는 이번 요청에 포함하지 않는다.
- 기존 파일 수정은 patch, 신규 파일은 write_file을 사용한다.
- 구현 전 새 seam/경계의 실패 테스트를 실행한다. 기존 동작 characterization은 원본에서 먼저 통과시킨다. 각 수직 slice를 RED → GREEN → 기존 회귀 확인 순서로 수행한다.
- 영역 간 파일 소유권은 분리하여 병렬 처리할 수 있으나, 각 영역 내부 순서는 아래와 같다. 부모가 Makefile/CI gate와 최종 통합을 소유한다.
- 새 프레임워크, dependency container, generic rule engine, blanket suppression, 테스트 deadline/coverage 완화는 추가하지 않는다.

## M1. Controller: read model과 결과 admission 분리

소유 파일:
- 수정: `controller/src/c2hunter_controller/app.py`
- 신규: `controller/src/c2hunter_controller/candidate_read.py`
- 신규: `controller/src/c2hunter_controller/dashboard_read.py`
- 신규: `controller/src/c2hunter_controller/c2_result_admission.py`
- 신규 테스트: `controller/tests/test_candidate_read.py`, `test_dashboard_read.py`, `test_c2_result_admission.py`

순서:
1. 기존 candidate/dashboard API 시험과 publication 시험을 baseline으로 실행한다.
2. 앱 부팅 없이 import 가능한 read-model 경계 및 candidate/workflow/TI/정렬/입력 불변 시험을 추가하고 RED를 확인한다.
3. 함수와 상수를 기능 단위로 이동한다. 필요한 이전 private import는 명시적 호환 alias로 남긴다. 하위 모듈에서 app를 역수입하지 않는다. repository·HTTP 로직을 새 generic abstraction으로 바꾸지 않는다.
4. 고정 now로 dashboard output·heartbeat expiry·missing/zero·suppression 구분을 검증한다.
5. C2 admission을 입력 parameters/result와 명시적 job ID를 받는 함수로 추출한다. 후보와 selection metadata를 반환하고 호출자가 기존 지점에서 job에 반영한다.
6. legacy/new worker metadata, bool count 거부, saved cap, operational candidate, 문자열 IP 정렬, UUID5/setdefault, 원본 미변경을 검증한다.
7. 기존 publish/rollback/CAS/ACK/enrichment 시험을 재실행한다. 오류 mapping, transaction, ACK 순서는 이동하지 않는다.

핵심 기존 gate: `test_dashboard_api.py`, `test_candidate_enrichment_api.py`, `test_candidate_workflow_storage.py`, `test_candidate_cap_publication.py`, `test_result_publication*.py`, `test_web_api_contract.py`.

완료 조건: 조립부와 하위 규칙 사이 단방향 의존성, 앱을 import하지 않는 단위시험, 기존 public response와 publication 회귀 PASS.

## M2. Analysis: scoring 단계와 beacon family 분리

소유 파일:
- 수정: `analysis/src/c2hunter_analysis/scoring.py`, `detectors.py`
- 신규: `analysis/src/c2hunter_analysis/_detector_common.py`, `detector_beacons.py`
- 신규 테스트: scoring 조합/registry·import compatibility 테스트 (고유 파일명 사용).

순서:
1. 여러 가중치, operational evidence, exact/structural signature, allowlist, endpoint penalty, TCP cap 조합의 완전한 Candidate 값을 원본에서 고정한다.
2. 새 책임 경계에 대한 실패 시험 후 scoring의 가중치 계산, 문맥 감점, volume 적용을 작은 내부 함수로 분리한다. public signature와 defaults는 보존한다.
3. beacon module 직접 import/공개 re-export/registry compatibility 시험을 RED로 실행한다.
4. beacon stream과 두 detector를 이동하고 공통 evidence/group/port helper는 아래 방향 모듈로 이동한다. 기존 `detectors._groups` monkeypatch seam의 실제 사용도 유지한다.
5. score, adjustment 순서/소수 정밀도/설명, evidence version/metrics/warnings, registry 순서, 단일-host opt-in, TCP suppression을 모두 보존한다.
6. 전체 analysis test 및 controller/worker detector 경로를 실행한다.

기존 gate: `test_domain_scoring.py`, `test_tcp_high_volume_scoring.py`, `test_single_host_detection_mode.py`, `test_directional_beacons.py`, `test_packet_beacons.py`, `test_detectors_integration.py`, `test_tcp_connection_attempts.py`, `test_tcp_session_gating.py`, `test_custom_detector.py` 및 controller HTTPS/worker parity 시험.

coverage 연계는 M4에서 부모가 수행한다. 전체 analysis 86%, 원래 detectors+이동된 implementation/helper 합산 90%를 유지한다.

## M3. Web: AnalysisHistory 기능 경계

소유 파일:
- 수정: `web/src/App.tsx`
- 신규: `web/src/AnalysisHistory.tsx`, `analysis.ts`, `AsyncState.tsx`, `listData.ts`, `viewFormatting.ts`
- 신규 테스트: `web/tests/AnalysisHistoryPage.test.tsx`, `web/tests/AnalysisHistoryArchitecture.test.ts`

순서:
1. 독립 화면 import/mount와 request/empty/error/mutation characterization을 RED로 실행한다.
2. 분석 이력 페이지와 전용 codec/결과 요약을 이동한다. 공통 Job 타입/terminal status와 기존 작은 presentation helper만 leaf 모듈로 이동한다.
3. App route는 같은 위치/provider/key 안에서 새 컴포넌트를 사용한다.
4. 구조 테스트로 App 역참조와 별도 fetch/XHR/QueryClient/provider 생성을 막는다.
5. 기존 navigation, pending edit/delete, Back/Forward, draft, focus/scroll, server pagination, unknown/zero/warning 계약 시험을 유지한다.

수정 제외: transport/auth/CSS, candidate/flow 소유권 로직, 화면 디자인, API 계약.
기존 gate: `ResultNavigation.test.tsx`, `Stage5HistoryInput.test.tsx`, `Stage5HistoryProducer.test.tsx`, `App.test.tsx`; browser `e2e/view-navigation.spec.ts`.

완료 조건: 독립 mount 가능, App 역의존성 없음, 실제 App route와 동일 동작.

## M4. 재발 방지 및 개발 가이드

부모 소유 파일:
- 신규 `tools/check_analysis_structure.py`
- 신규 `controller/tests/test_analysis_structure.py`
- 수정 `Makefile`, `controller/tests/test_ci_pipeline_structure.py`
- 신규 `docs/maintainability.md`; 기존 `docs/architecture.md`에 해당 개발 구조 문서 링크 추가.

순서:
1. stdlib/internal 허용, controller/worker/외부 package 거부, runtime cycle, TYPE_CHECKING back-reference, 상대/절대/함수 내부 import, facade 역수입, 미해결 모듈, syntax/empty inventory를 합성 fixture로 RED 확인한다.
2. stdlib AST 기반 검사기를 구현한다. production을 import/실행하지 않는다. 타입 전용 edge와 runtime edge를 구별한다. 동적 import security sandbox라고 주장하지 않는다.
3. `make lint`에 검사 연결. 새 미추적 구현도 개발 중 검사할 수 있도록 분석 source 디렉터리의 명시적 범위만 검사하고, backup/운영 파일은 읽지 않는다. Git-index 전용 실행이 새 구현을 누락하는 문제를 피한다.
4. detector coverage 명령에 이동된 모듈 모두를 추가하고 exact CI recipe 시험을 함께 변경한다. 86/90 기준과 기존 gate는 낮추지 않는다.
5. 모듈 소유권, 의존성 방향, 기능별 변경 위치, 테스트 명령, public compatibility seam, 후속 과제를 가이드로 남긴다.

## M5. 독립 리뷰와 최종 검증

1. 모든 구현 결과와 diff를 부모가 읽고 기존 제외 파일 보존을 확인한다.
2. 독립 리뷰로 behavior parity, monkeypatch seam, publication order, React owner/key, dependency checker 오탐/누락, coverage denominator를 검사한다.
3. 발견된 blocker는 regression test 후 수정한다. 리뷰가 미완료인 채 완료 선언하지 않는다.
4. 문서/계획을 포함한 최종 편집을 끝낸 뒤 각각 실행:
   - `make test`
   - `make lint`
   - `make build` (로컬 compile/Go/Web/tarball/container build; 서비스 시작/재시작 없음)
   - `make test-coverage-analysis` (이동된 detector 전체를 포함)
   - `npm --prefix web run test:e2e -- e2e/view-navigation.spec.ts` (테스트가 소유하는 격리 preview server만 사용)
   - `git diff --check`
5. 실패를 setup/기존/회귀로 구분하며 실제 로그에 없는 성공을 주장하지 않는다. browser fixture acceptance와 운영 GUI 9001/LIVE sensor acceptance는 별도로 기록한다. 운영 서비스를 이번 소스 리팩터링용으로 재시작하거나 운영 데이터를 변경하지 않는다.
6. 변경 전후 물리 줄/바이트/함수 span은 도구로 재측정하고, 크기 감소를 성능 향상이나 모든 기술 부채 해소로 표현하지 않는다.

## 이번 실행에서 하지 않는 후속 과제

- `production.py`/`repositories.py`의 domain repository 분리: transaction/locking/protocol 매트릭스 선행 필요.
- controller/worker AnalysisContext 생성 통합: mandatory/default 필드 차이의 호환 계약 선행 필요.
- enrichment executor lifecycle 객체화 및 FastAPI lifespan 전환: shutdown/재설정/inflight 부작용 검증이 필요한 별도 변경.
- FlowReview·candidate 상세 전체 분리: retained owner와 작업 수명 계약을 그대로 검증하는 별도 feature slice.
- 전체 schema/type 재설계, 자동 API codegen, frontend 디자인 변경, 탐지 정책 조정, dependency 업데이트.

이 항목들은 이번 완료 범위가 아닌 명시적 backlog이다. 완료 보고는 M1–M5의 실제 결과와 미확인 운영 gate를 분리한다.

PR #23 병합 이후 후속 영역의 구체화와 실행은
[2차 실행 계획](2026-12-08_135811-maintainability-phase2.md)에서 추적한다.
위 내용은 1차의 원래 범위와 기준선을 보존한 기록이다.
