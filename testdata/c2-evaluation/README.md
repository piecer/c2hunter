# C2 offline evaluation v1

이 디렉터리는 실제 C2/정상 정답 corpus를 포함하지 않는다. 기존 생성 PCAP와 테스트 fixture는 합성 기능 검증 자료이며 운영 탐지율 기준선이 아니다. 민감 PCAP, 인증 정보, payload 원문을 Git에 추가하지 않는다.

공개 표본의 [외부 평가 기준선과 분모별 검산](../../docs/c2-evaluation/README.md)은 별도 문서에 있다. 해당 결과 CSV는 이 CLI의 입력 manifest가 아니다.

## 실행

저장소 가상환경에서 로컬 manifest를 명시적으로 지정한다. 출력은 존재하지 않는 새 디렉터리여야 한다.

```sh
.venv/bin/python -m c2hunter_controller.c2_evaluation_cli \
  --manifest /approved/local/development-manifest.json \
  --split VALIDATION --ai-limit 1 --arm-id rules-baseline \
  --output artifacts/c2-evaluation/new-run-id
```

출력은 `baseline.json`, `baseline.md`, `miss-ledger.json`, 파일 SHA-256을 기록한 `complete.json`이다. 완료 receipt가 없는 디렉터리는 실패/부분 출력이며 평가 결과로 채택하지 않는다. 재실행은 새 경로를 사용한다. 기존 출력은 덮어쓰거나 삭제하지 않는다. CLI 오류는 입력 원문을 출력하지 않는다.

`complete.json`은 직렬화를 모두 끝낸 뒤 exclusive create로 기록한다. 직렬화 실패는 완료 파일을 만들지 않는다. 파일 존재만으로 완료를 판단하면 안 된다. receipt의 `schema_version=c2-evaluation-complete-v1`, 정확한 세 산출물 이름, 각 실제 파일 bytes의 SHA-256을 검증해야 한다. 파일 쓰기 실패나 프로세스 중단에 대한 atomic/durable publication은 보장하지 않으며 비어 있거나 잘린 receipt도 실패 출력이다.

## 입력 계약

실행 가능한 schema의 소유자는 `controller/src/c2hunter_controller/c2_evaluation_manifest.py`의 `EvaluationManifest`와 `load_manifest`다. `EvaluationManifest.model_json_schema()`로 구조 schema를 얻을 수 있지만 JSON Schema만으로 digest, 중복, split/epoch 의미 검증을 대신할 수 없다.

- `schema_version`: `c2-evaluation-v1`.
- `corpus_id`, `source_description`, `license`, `privacy` (`SANITIZED`/`LOCAL_RESTRICTED`).
- `provenance`: `SYNTHETIC`, `PUBLIC_LABELED`, `OPERATIONAL_LABELED`, `UNLABELED`.
- `experiment`: 필수 `c2-experiment-v1` 선언. 아래 실행 binding 계약을 따른다.
- 각 case는 `case_id`, `split`, `campaign_id`, `source_group`, `source_sha256`, `host_epochs`, `job`, `episodes`를 갖는다.
- `source_sha256`은 원본 `job` 객체를 `json.dumps(job, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()`로 직렬화한 SHA-256이다. PCAP 원본 digest와 혼동하지 않는다. 원본 capture 식별은 별도의 `source_group`과 oracle reference로 유지한다.
- `job`에는 dataset/sensor/time/internal_networks/analysis/flow_records 및 선택적 allowlist만 허용한다. 정책 기본값은 현재 생산 `AnalysisParameters`에서 얻고, 유효 설정 digest를 결과에 기록한다. 라벨·oracle은 탐지기 입력에 넣지 않는다.
- episode는 host/host_epoch/sensor/peer/protocol/service_port/domain/start/end, label, oracle/reference를 명시한다. 시간은 timezone 필수이고 episode는 반개구간 `[start, end)`다. host epoch는 corpus 제공자가 확인한 binding이며 패킷만으로 검증한 값이 아니다.
- label은 `CONFIRMED_C2`, `CONFIRMED_BENIGN`, `UNKNOWN`. oracle은 `SYNTHETIC_SCENARIO`, `ANALYST`, `LAB_RECORD`, `DATASET_LABEL`, `UNREVIEWED`. UNKNOWN은 UNREVIEWED와 함께 쓰고 supervised 분모에서 제외한다. provenance enum 자체는 독립 정답을 입증하지 않는다.
- 확인한 정상 episode에만 선택적으로 `control_group`을 기록한다: `UPDATE`, `MONITORING`, `CLOUD_CDN_SAAS`, `DNS`, `NTP`, `BULK_TRANSFER`, `RECONNECT`. 미지정 정상 사례는 `UNSPECIFIED`로 집계한다. 이 값은 data digest에 포함하되 중복 episode를 구분하는 키나 탐지·정렬 입력으로 쓰지 않는다. 서비스 이름이나 포트로 정답을 추정하지 않는다.
- 입력 4 MiB, 최대 16 case, 전체 8,192 flow, case당 최대 256 episode. 중복 JSON key, 잘못된 IP/시간/epoch/digest, 중복 episode 및 동일 관측 case, split 간 campaign/source/host-epoch/동일 전체 관측 누출을 거부한다. 부분적으로 겹친 capture와 변형된 template의 독립성은 source_group/campaign_id를 정확히 지정하고 독립 검토해야 한다.
- packet_count/total_bytes/duration_seconds는 명시되어야 한다. raw packet/payload sample, C2 이외 module, 만료 allowlist, custom detector 환경 설정은 v1에서 지원하지 않는다. 미지원 입력을 임의로 제거해 성공시키지 않는다.
- detector 실행 전에 shadow 수치 한계를 적용한다: `packet_count`는 정수 `[1, 2**53]`, `total_bytes`는 정수 `[0, 2**53]`, `duration_seconds`는 유한 수 `[0, 31_536_000]`이다. TCP flag 값도 `2**53`을 넘지 않아야 한다. 관측 시간에 duration과 1 microsecond를 더한 값은 원래 timezone 및 UTC에서 datetime 범위 안이어야 한다.
- `packet_sizes`는 최대 32개 정수 `[0, 65535]`만 허용한다. 음수·초과값·boolean·문자열·실수를 제거하거나 변환하지 않고 입력 전체를 거부한다. flow `protocol`은 비어 있지 않은 대문자이며 앞뒤 공백이 없어야 한다. `tcp`를 `TCP`로 고쳐 평가하지 않는다.
- `payload_length`는 unknown/null 또는 정수 `[0, 2**53]`만 허용한다. packet-burst event의 payload 합계와 통계 계산 전에 검사하며 초과값을 clamp하거나 행을 제거하지 않는다. 전체 8,192 flow 한계와 함께 event 합계/통계의 float overflow를 방지한다. null/생략과 측정값 0의 구분은 유지한다.
- event-shape 경로의 나머지 수치도 기존 검증을 유지한다: `average_packet_size`는 유한 수 `[0, 65535]`, payload entropy/printable ratio는 각각 `[0, 8]`/`[0, 1]`, TCP shape counter는 `packet_count` 이하, SYN 관측 offset은 duration 이내(최대 `31_536_000_000_000` microseconds), sequence는 uint32다. packet-only transport metadata는 기존 C2 Flow 변환에서 사용하지 않으며 이 수정은 생산 변환/탐지기 동작을 바꾸지 않는다.
- `analysis`는 생산 `AnalysisParameters`의 기본값과 weight 범위 `[0, 2]`를 그대로 사용한다. 정수 weight의 float 변환 overflow도 offline 모델 검증에서 `ValueError`로 거부한다. CLI의 예외 catch만 늘리는 처리가 아니며 잘못된 입력은 detector 실행/출력 디렉터리 생성 전에 기존 `EVALUATION_REJECTED` 메시지로 거부된다.
- 동일 전체 관측의 identity는 모델 기본값을 포함하고 timestamp를 UTC instant로 비교하며 flow 순서는 무시하되 중복 개수는 유지한다. 생략과 기본값 명시는 동일 관측이다(예: `attack_target_ip: null`, `packet_sizes: []`). 선택적 측정의 unknown/null과 실제 0, SYN 관측의 null과 빈 배열은 구별한다. 필수 측정값 생략은 기본값으로 채우지 않고 거부한다. 이 identity는 중복/split 검사 전용이며 원본 `source_sha256` 계산과 detector 입력의 필드 존재 여부·시간 표기는 바꾸지 않는다.
- 개발 CLI는 DEVELOPMENT/CALIBRATION/VALIDATION만 지원한다. FINAL_HOLDOUT이 포함된 파일은 flow 모델 검증 전에 거부한다. JSON envelope bytes는 검사를 위해 읽히므로 최종 holdout 파일 자체는 개발 평가 경로 밖의 별도 접근 통제 저장소에 보관한다.

## 사전 실험 선언과 실행 binding

`c2_evaluation_experiment.py`의 `ExperimentContract`가 선언 schema의 소유자다. 실제 평가 전에 코드·입력·설정·예산을 확정하고 manifest를 보관한다. 평가 중 digest를 새 값으로 바꾸어 불일치를 통과시키지 않는다.

- `arm_id`, `comparison_id`, `budget_id`를 명시한다. CLI `--arm-id`, `--ai-limit`, `--local-publication`은 선언과 일치해야 한다. Python API에서 `arm_id`를 생략하면 manifest에 선언된 arm을 실행하며, 명시하면 일치 검사를 추가한다.
- 모든 case에 동일한 `max_candidates`를 적용한다. `ai_limit`은 1–5이며 `review_scope`는 `SHADOW_SELECTION_ONLY_NO_REVIEW_EXECUTION`이다. 실제 모델/사람 검토의 실행 예산이나 완료를 의미하지 않는다.
- `feed_revision`, `model_revision`, `historical_baseline_revision`은 현재 모두 `NOT_USED`만 허용한다. `acceptance_policy`는 보고서의 `c2-recall-policy-v1` 목표와 정확히 같아야 한다. `claimed_git_revision`은 40자리 소문자 Git SHA 또는 `NOT_ASSERTED`이며 실제 Git 상태를 검증했다는 뜻이 아니다.
- 선언 시 `current_runtime_binding().model_dump(mode="json")`으로 `runtime`을 만든다. `SOURCE_MODULES`의 명시적인 파일 bytes와 Python 구현/버전, Pydantic 버전을 묶는다. 평가기는 같은 inventory를 다시 계산해 다르면 detector 실행 전에 거부한다. CLI에서 import 순서로 provenance를 덮어쓰지 않는다. 이전 실행 선언을 재사용하지 말고 새 비교용 선언을 별도로 고정한다.
- 각 원본 case를 `EvaluationCase.model_validate_json(json.dumps(raw_case))`로 검증한 뒤 `case_binding(case).model_dump(mode="json")`으로 `experiment.cases`를 만든다. 각 pin은 원본 job digest, 관측·라벨·그룹·scope를 포함하는 data digest, 전체 유효 analysis/allowlist/internal-network configuration digest를 구분한다. source pin 생성은 최종 코드 수정 후에 수행한다.
- 평가기는 요청 split만이 아니라 manifest의 모든 case pin과 동일 후보 예산을 먼저 검사한다. 보고서의 `experiment`, `comparison`, `runtime_binding`에 선언과 실제 검증 결과를 남긴다. 동일 comparison/budget 이름만으로 실험 동등성을 증명하지 않으며 `comparison_equivalence=NOT_ESTABLISHED`다. 데이터·설정·예산의 개별 digest를 독립적으로 비교해야 한다.

이 binding은 저장소 checkout의 유한 source-byte 계약이다. 전체 Git tree/image, 미포함 전이 의존 모듈, 제3자/stdlib/native 라이브러리, 로드된 bytecode/monkeypatch/동시 파일 교체를 증명하지 않는다. 신뢰한 고정 source tree의 새 프로세스에서 실행하며 새 replay 의존성을 추가하면 inventory를 검토해야 한다. custom detector는 거부한다. 실제 feed/model/history/LIVE/운영 publication은 제외한다. manifest 작성자가 선언한 라벨 독립성이나 Git revision을 코드 hash만으로 입증하지 않는다.

## 평가 의미와 한계

실제 `jobs.evaluate_candidates`, `jobs.calculate`, `_shadow_candidate_selection`을 호출한다. 점수·정렬을 평가기에서 복제하지 않는다. opt-in observer는 실제 context의 scoped flow, detector gate를 거친 evidence, scored candidate를 관측한다. 관측은 있지만 target/scope에서 제외된 episode는 `INPUT_FILTERED`로 구분한다. allowlist 없는 별도 실행은 반사실 비교이며 정책 이전의 원래 evidence trace가 아니다. 선택 성공은 durable publication/GUI 노출 성공이 아니다.

기본값은 `publication_status=NOT_EXECUTED`다. `--local-publication`을 명시하면 `c2_evaluation_publication.py`가 독립 오프라인 composition root로서 invocation-owned 임시 SQLite와 메모리 delivery adapter를 조립한다. 기존 `bind_results`의 admission/저장/ACK 후 연결을 닫고 새 연결로 결과를 읽는다. `LOCAL_SQLITE_REPLAY`와 `local_publication_episode_recall`은 이 로컬 경로만 나타낸다. 미실행 지표는 0이 아니라 null이다. 운영 저장소·Redis·LIVE·GUI·enrichment는 실행하지 않으며 임시 데이터베이스는 해당 호출이 정리한다. 구조 gate의 구체 저장소 허용은 이 조립 모듈에 한정되며 평가 계산 모듈에는 허용되지 않는다.

`legacy`는 종전처럼 `single_host_composite_beacon` 1.5.0의 HOST 근거와 전체 구간의 유일한 host/sensor/service 관측만 인정한다. `service-v1`은 실제 탐지 실행의 기여 행으로 `periodic_beacon` 1.3.0, `single_host_composite_beacon` 1.5.0, `non_well_known_port` 1.2.0을 확인한다. 각 근거의 표본 수와 시작·마지막 관측을 대조하고 **모든 기여 행**이 같은 sensor·host·peer·TCP/UDP·서비스 포트·domain에 속하며 duration까지 하나의 episode 안에 들어야 한다. domain 지정 시 정확한 일치를 요구한다. 이는 그 근거가 연결된 통신이라는 뜻이지 점수의 단독 원인이거나 해당 domain의 소유권이 확인됐다는 뜻이 아니다. 혼합 근거, 중복 귀속, 지원하지 않는 버전, 서비스 범위 초과로 원본 연결이 사라진 경우, discovery-only IP는 추측하지 않는다. `ATTRIBUTION_UNRESOLVED`도 confirmed C2 전체 분모에 남는다.

`miss-ledger.json`에서 `gate_detectors`, `without_allowlist_detectors`(별도 비교 실행), `scored_detectors`, `selected_detectors`를 구분한다. `eligible_peer_rank`는 통신 상태를 포함한 IP 순위로 귀속 성공을 뜻하지 않는다. 같은 IP의 다른 서비스가 살아남은 경우(`SERVICE_NOT_RETAINED`), 정책 적용 후 귀속 근거가 사라진 경우(`POLICY_CONTEXT_EFFECT`), gate 통과 후 원인을 더 특정하지 못한 경우(`GATED_NOT_SCORED`), 최저점 미달(`BELOW_THRESHOLD`), 실제 상한 탈락(`CANDIDATE_LIMIT`)을 분리한다. 계산 결과가 원래 정렬·근거와 다르면 평가를 거부한다. 로컬 게시의 ACK·재조회 및 동일한 후보 ID와 근거가 확인되지 않으면 해당 episode에 게시·AI 선정 실적을 부여하지 않는다.

`metrics.confirmed_c2_miss_reasons`는 미선정 양성을 한 번씩 센다. `detector_episodes`는 양성 episode를 지지한 탐지기마다 한 번씩 세므로 합산하지 않는다. 근거가 없는 탐지기를 실패 원인으로 지목하지 않는다. `matcher_delta`는 **동일한 선정 결과**를 이전 귀속 방식으로 해석했을 때와의 차이이며 탐지율 향상이 아니다.

## 고정 예산 비교 (오프라인 전용)

`cases[].review_comparison`은 S08의 `RULE` 선택기를 실제 상한 내 C2 후보에 적용한다. 통신 상태가 쓰던 자리는 재사용하지 않는다. `CONTEXT`와 `DIVERSE`는 상한 전의 정책·최저점 통과 후보까지 보되, 같은 수의 조사 대상에서 마지막 점수와 동점인 양의 점수 후보를 최대 한 자리만 교체한다. `review_limit`은 기존 `ai_limit`(1~5)이며 모델 호출이나 수동 조사 실행은 없다. 적격 C2가 256개를 넘으면 `POOL_LIMIT`, 비교 미측정(null)으로 두고 기존 평가 결과를 보존한다.

주기와 단일 호스트 비콘은 `CADENCE` 한 종류다. TCP 세션 품질은 별도의 지지표가 아니다. `service-v1` 적용 시 동일 서비스의 주기 근거만 있고 다른 gate 근거가 없는 경우만 교체 대상(`defer`)이 될 수 있다. 혼합 서비스·독립 근거·불명확한 방향은 보류하지 않는다. 관측된 복수 연결, 신뢰 DNS/NTP, CDN·대량 전송 정책 감점은 참고 지표이지 정상 판정이나 일괄 제외 조건이 아니다.

`CONTEXT`는 다른 근거 종류가 함께 있거나 명령·서명 근거가 있는 첫 동점 후보를, `DIVERSE`는 남은 목록에 없는 근거 종류가 가장 많은 동점 후보를 비교한다. 탐지기 유형이 달라도 통계적으로 독립이라는 뜻은 아니다. `gained`/`displaced`는 IP, `metrics.review_effect`의 라벨·대조군별 증감은 귀속된 episode 단위다. `UNKNOWN`과 미귀속 IP는 따로 센다. 대조군이 없거나 비교가 제외된 사례를 오탐 0으로 해석하지 않는다. 원래 게시·AI shadow·S08 수동 조사 결과는 이 비교로 바뀌지 않는다.

`candidate_recall`은 오프라인 candidate 선택 단계 지표이며 운영 노출/탐지율이 아니다. `auxiliary_ip_selection_recall`은 case/IP 단위 보조 지표일 뿐 host/service 탐지 성공이 아니다. `ai_rule_supported_episode_recall`은 rule evidence가 뒷받침하는 episode가 shadow 선택 예산에 들어갔는지만 측정한다. 로컬 publication을 사용하면 재조회된 후보를 AI selector에 전달한다. 실제 모델 호출·판정·역사 기준선·LIVE 수집·운영 publication은 실행하지 않는다. 미귀속 후보는 benign/FP로 간주하지 않는다. 0분모는 null이며 host-day FP, confidence interval, 최종 판정 recall은 미측정이다.

결과의 `cases[].configuration_sha256`은 분석 파라미터만 비교하는 기존 지표다. 예외 목록·내부 네트워크까지 포함한 설정은 `experiment.cases[].configuration_sha256`과 전체 비교용 `comparison.configuration_sha256`으로 확인한다. source digest는 전체 Git tree/배포 image의 증명이 아니다. 비교에는 사전에 정한 baseline/candidate source와 같은 데이터·설정·budget 및 실제 독립 라벨이 필요하다. v1은 항상 `operational_effectiveness_verified=false`이며 합성 report로 기본값 변경이나 출시 승인을 내리지 않는다.

## 회귀검증

```sh
.venv/bin/pytest -q controller/tests/test_c2_evaluation*.py
```

테스트는 기존 canonical `make test-unit-python` 및 CI Python 수집 범위에 포함된다. 이 도구의 구현과 실제 baseline 확보, 운영 publication 검증, 최종 holdout 채택은 별도 완료 조건이다.
