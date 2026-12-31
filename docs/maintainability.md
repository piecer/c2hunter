# 유지보수 가이드

이 문서는 개발자가 기능 변경 위치와 회귀시험을 찾기 위한 코드 지도다. 배포 구조는
[architecture.md](architecture.md), 기능별 HTTP 계약은 해당 API 문서가 권위다.
대규모 파일 분할 자체가 목표가 아니라, 서로 다른 변경 이유와 부작용의 소유자를 분리한다.

## 변경 위치

| 변경하려는 책임 | 소유 모듈 | 여기에 넣지 않는 것 |
|---|---|---|
| 저장소·서비스 선택, 인증·수명 연결, 라우터 등록 순서 | `controller/src/c2hunter_controller/app.py` | 개별 HTTP 핸들러, 결과 저장·ACK, 후보 표현/점수 계산 규칙 |
| 공통 HTTP 미들웨어·오류 응답, 계정 경계 | `controller/src/c2hunter_controller/controller_http.py`, `controller/src/c2hunter_controller/auth_http.py` | 기능별 요청 처리, 저장소 선택 |
| 작업 접수·재분석 HTTP | `controller/src/c2hunter_controller/analysis_jobs_api.py` | 원본 보존·예약 정책, worker 결과 처리 |
| 작업 전달·PCAP 준비, 인라인 실행 | `controller/src/c2hunter_controller/analysis_dispatch.py`, `controller/src/c2hunter_controller/analysis_execution.py` | HTTP 등록, 결과 큐 ACK |
| worker 결과와 ACK, 작업 예약·종료 감사 연결 | `controller/src/c2hunter_controller/result_publication.py`, `controller/src/c2hunter_controller/job_publication.py` | backend별 트랜잭션 구현 |
| 명시적 application lifespan, 결과 consumer, investigation 수명 연결 | `controller/src/c2hunter_controller/app_lifespan.py` | 임의 hook registry, 서비스/설정 dependency bag, borrowed 저장소 close |
| 감사 보존 native callback과 retention generation | `controller/src/c2hunter_controller/auth_retention.py` | router handler 등록, 다른 서비스의 종료 정책 |
| 후보 public projection, TI 요약, workflow 결합/정렬 | `controller/src/c2hunter_controller/candidate_read.py` | HTTP route, provider 호출, 결과 저장/ACK |
| dashboard 시각·집계·bounded 표현 | `controller/src/c2hunter_controller/dashboard_read.py` | 앱 초기화, 새 capture/analysis 실행 |
| worker C2 후보 cap/metadata 검증/안정 ID | `controller/src/c2hunter_controller/c2_result_admission.py` | repository write, job 전환, queue ACK |
| C2 flow/context/scoring 옵션 공통 구성 | `analysis/src/c2hunter_analysis/c2_input.py` | adapter별 필수 키/기본값, detector 실행, 출력 직렬화 |
| C2 패킷·집계 관측 검증과 데이터셋 요약 | `analysis/src/c2hunter_analysis/protocol_observations.py` | 수집 권한, 저장 트랜잭션, 점수 계산 |
| Controller/Worker C2 진입점 | `controller/src/c2hunter_controller/jobs.py`, `sensor/worker/src/c2hunter_worker/analysis.py` | 공통 flow 변환/옵션 계산의 복제 |
| Enrichment pool/future/capacity/background repository 소유 | `controller/src/c2hunter_controller/candidate_enrichment_runtime.py` | provider 정책, management 등록, primary repository 종료 |
| 후보 자동화, 연동 설정·클라이언트 선택 | `controller/src/c2hunter_controller/candidate_automation.py`, `controller/src/c2hunter_controller/integration_policy.py` | executor 세대 교체, HTTP 등록 |
| 기능별 저장 포트 | `controller/src/c2hunter_controller/repository_ports.py`, `controller/src/c2hunter_controller/repository_domain_ports.py` | 구현 선택, SQL, 새 광역 인터페이스 |
| 호환 Repository 합성, Memory·SQLite 공개 클래스 | `controller/src/c2hunter_controller/repositories.py` | 포트 메서드 재선언, 추출한 작업·인덱스 구현 복제 |
| PostgreSQL 공개 클래스, 연결·공유 cursor 관리 | `controller/src/c2hunter_controller/production.py` | 스키마 초기화 본문, MinIO 객체 전송 구현 |
| Detector weight preset 저장 도메인 | `controller/src/c2hunter_controller/_detector_preset_storage.py` | schema 변경, generic CRUD, 다른 도메인의 transaction 소유 |
| 후보 결과 저장·교체, 단건/필터/page/ref/set 조회 | `controller/src/c2hunter_controller/_candidate_result_storage.py` | workflow 변경, job publication/삭제, schema 변경, 새 transaction 정책 |
| 후보 판단/조치/TI/MISP 이력, claim, workflow 집계 | `controller/src/c2hunter_controller/_candidate_workflow_storage.py` | 후보 결과 replacement/page/ref, publication, provider 실행, 새 transaction 정책 |
| 분석용 도메인 값/프로토콜 | `analysis/src/c2hunter_analysis/domain.py` | FastAPI/Pydantic/저장소 구현 |
| 도메인 접미사 검증과 레이블 비교 | `analysis/src/c2hunter_analysis/domain_suffix.py` | 사용자 입력 재작성, 외부 DNS 조회 |
| 작업별 정책 시각·서비스 근거와 점수 | `analysis/src/c2hunter_analysis/c2_policy.py`, `analysis/src/c2hunter_analysis/service_scoring.py` | 기본 정책 변경, 서비스 간 점수 합산 |
| 명령 구간과 대상별 비교 | `analysis/src/c2hunter_analysis/command_episodes.py` | legacy 명령 창 변경, 후보 게시 |
| IP별 최초 선정 기록과 게시 검증 | `analysis/src/c2hunter_analysis/policy_trace.py`, `controller/src/c2hunter_controller/policy_publication.py` | 탐지 재실행, Worker 인증, 저장소 트랜잭션 |
| detector registry와 공통 실행 순서 | `analysis/src/c2hunter_analysis/detectors.py` | 추출된 beacon family의 재구현 |
| evidence 생성/그룹·역할 helper | `analysis/src/c2hunter_analysis/_detector_common.py` | registry 역참조, transport |
| packet/directional/단일-host beacon | `analysis/src/c2hunter_analysis/detector_beacons.py` | 최종 candidate 점수/저장 |
| 작업 내부 오프라인 burst 수집·시간창·유효 표본 | `analysis/src/c2hunter_analysis/beacon_streams.py`, `analysis/src/c2hunter_analysis/beacon_windows.py`, `analysis/src/c2hunter_analysis/beacon_features.py` | 실제 점수 변경·게시·작업 간 이력 조회 |
| 단일 캡처 진단·출처·정책 경계 | `analysis/src/c2hunter_analysis/protocol_behavior.py`, `analysis/src/c2hunter_analysis/protocol_capture.py`, `analysis/src/c2hunter_analysis/_protocol_policy.py`, `analysis/src/c2hunter_analysis/protocol_types.py` | 운영 등록·저장·점수 변경, 집계에서 누락된 원본 복원 |
| DNS 한 쌍과 질의 집단 | `analysis/src/c2hunter_analysis/_dns_message.py`, `analysis/src/c2hunter_analysis/detector_dns.py` | 외부 이름 조회, 리졸버 악성 판정 |
| 첫 TCP 메시지와 반복 형태 | `analysis/src/c2hunter_analysis/_protocol_connections.py`, `analysis/src/c2hunter_analysis/_protocol_http.py`, `analysis/src/c2hunter_analysis/_protocol_tls.py`, `analysis/src/c2hunter_analysis/detector_protocol_behavior.py` | 복호화, 본문 해석, 협상·사용자 신원 추정 |
| 작업별 서비스 관측·DNS 출처 | `analysis/src/c2hunter_analysis/_service_types.py`, `analysis/src/c2hunter_analysis/_service_dns.py`, `analysis/src/c2hunter_analysis/service_relations.py` | IP·인증서만으로 서비스 연결, 네트워크 조회 |
| 승인 작업 간 시계열 비교 | `analysis/src/c2hunter_analysis/service_windows.py` | 수집 공백 보간, 작업 간 응답 귀속, 점수 변경 |
| 가중치·정책 감점·volume cap·최종 정렬 | `analysis/src/c2hunter_analysis/scoring.py` | detector 실행, HTTP/schema 의존성 |
| Web route/provider 조립과 기존 미분리 화면 | `web/src/App.tsx` | 분석 이력의 query/mutation 재구현 |
| 분석 이력 화면/URL codec/결과 요약 | `web/src/AnalysisHistory.tsx` | 독립 QueryClient, 직접 fetch/XHR |
| 후보 상세 route와 해당 AI/enrichment/evidence 표시 | `web/src/CandidateDetail.tsx` | App/provider 조립, 새 인증 소유자 |
| 수동 조사 목록과 페이지 간 일관성 검증 | `web/src/DiscoveryQueue.tsx`, `web/src/discoveryQueue.ts` | 자동 조회·생성, 원래 후보와의 병합, 숨겨진 점수 추정 |
| Job/candidate flow 검토와 retained operation owner | `web/src/FlowReview.tsx` | presentation history를 operation owner로 대체, 새 transport |
| 공유 Job 타입/종료 상태 | `web/src/analysis.ts` | React 컴포넌트, API 요청 |
| 목록 envelope, 기존 formatting, query 표시 | `web/src/listData.ts`, `viewFormatting.ts`, `AsyncState.tsx` | 페이지 업무 규칙, 인증 상태 |
| Web transport/인증 epoch | `web/src/api.ts`, `authentication.ts` | 개별 화면 표현 |

## 검증 대상 모듈

| 책임 | 소유 모듈 | 진입점 | 회귀시험 | 검증 함수 |
|---|---|---|---|---|
| 인증 메타데이터의 TTL과 무효화 | `controller/src/c2hunter_controller/auth_cache.py` | `MetadataCache` | `controller/tests/test_auth_hot_path.py` | `test_policy_cache_deadline_includes_database_snapshot_age` |
| 인증 전용 연결 풀과 트랜잭션 종료 | `controller/src/c2hunter_controller/auth_connections.py` | `AuthConnections` | `controller/tests/test_auth_hot_path.py` | `test_reuses_connection_but_rolls_back_exception_and_releases_on_close` |
| HTTP 감사 전용 워커와 대기열 포화 처리 | `controller/src/c2hunter_controller/auth_http_audit.py` | `HttpAuditWorker` | `controller/tests/test_auth_hot_path.py` | `test_audit_saturation_is_closed_and_cancelled_waiter_does_not_lose_event` |
| 오프라인 C2 평가 입력 | `controller/src/c2hunter_controller/c2_evaluation_manifest.py` | `load_manifest` | `controller/tests/test_c2_evaluation_manifest.py` | `test_accepts_closed_synthetic_manifest_without_mutating_input` |
| 사전 실험·유한 source/runtime binding | `controller/src/c2hunter_controller/c2_evaluation_experiment.py` | `ExperimentContract` | `controller/tests/test_c2_evaluation_experiment.py` | `test_public_evaluator_rejects_source_drift_before_detector` |
| 제한된 C2 episode 귀속 | `controller/src/c2hunter_controller/c2_evaluation_matching.py` | `exclusive_evidence` | `controller/tests/test_c2_evaluation.py` | `test_overlapping_labels_cannot_reuse_one_evidence_reference` |
| 생산 선택기 기반 C2 평가 | `controller/src/c2hunter_controller/c2_evaluation.py` | `evaluate_manifest` | `controller/tests/test_c2_evaluation.py` | `test_runs_real_pipeline_and_counts_one_episode_once` |
| 정상 대조와 고정 예산 비교 | `controller/src/c2hunter_controller/c2_evaluation_review.py` | `review_priorities` | `controller/tests/test_c2_evaluation_controls.py` | `test_control_result_never_trains_its_own_priority` |
| 로컬 C2 평가 보고서 | `controller/src/c2hunter_controller/c2_evaluation_cli.py` | `main` | `controller/tests/test_c2_evaluation_cli.py` | `test_cli_writes_bound_report_and_refuses_overwrite` |
| 오프라인 전용 SQLite 조립·publication 재조회 | `controller/src/c2hunter_controller/c2_evaluation_publication.py` | `replay_publication` | `controller/tests/test_c2_evaluation_publication.py` | `test_local_publication_reads_back_actual_production_admission` |
| opt-in 탐지 단계 관측 | `controller/src/c2hunter_controller/jobs.py` | `evaluate_candidates` | `controller/tests/test_c2_evaluation_trace.py` | `test_observer_exposes_target_filter_before_detector_execution` |
| 작업 내부 관측의 오프라인 동점 비교 | `controller/src/c2hunter_controller/beacon_shadow.py` | `compare_job` | `controller/tests/test_beacon_shadow.py` | `test_shadow_replays_one_snapshot_without_mutating_the_saved_selection` |
| 승인 이력의 원본·세대 재검증 | `controller/src/c2hunter_controller/_service_admission.py` | `admit` | `controller/tests/test_service_history_sqlite.py` | `test_real_approval_readback_and_target_is_not_automatically_approved` |
| 서비스 이력의 오프라인 비교 | `controller/src/c2hunter_controller/service_history.py` | `compare_service_history` | `controller/tests/test_service_history_sqlite.py` | `test_rotated_endpoint_is_not_a_new_tenant_or_a_baseline_write` |
| 로컬 IOC 파일 및 승인 해시 | `controller/src/c2hunter_controller/_discovery_feed.py` | `load_feed` | `controller/tests/test_discovery_feed.py` | `test_review_reads_only_the_configured_local_snapshot` |
| 수동 조사 대상 및 저장 정책 | `controller/src/c2hunter_controller/_discovery_scope.py` | `review_scope` | `controller/tests/test_discovery_scope_input.py` | `test_sparse_observation_survives_without_rule_or_behavior` |
| 동일 예산 비교 | `controller/src/c2hunter_controller/_discovery_selection.py` | `select_review` | `controller/tests/test_discovery_selection.py` | `test_one_slot_is_shared_and_each_arm_can_only_use_its_own_evidence` |
| 수동 조사 결과의 원본 결속 | `controller/src/c2hunter_controller/_discovery_storage.py` | `publish_review` | `controller/tests/test_discovery_storage.py` | `test_sqlite_durable_compare_publish_replay` |
| 재조회 및 공개 범위 | `controller/src/c2hunter_controller/_discovery_document.py` | `decode` | `controller/tests/test_discovery_document.py` | `test_all_256_rows_reachable_with_bounded_body_and_fixed_summary` |
| 수동 조사 조립 | `controller/src/c2hunter_controller/c2_discovery_queue.py` | `manual_review` | `controller/tests/test_c2_discovery_queue.py` | `test_analyst_sees_pre_rule_hits_without_ai_or_rule_publication` |
| 수동 조사 API | `controller/src/c2hunter_controller/discovery_api.py` | `discovery_router` | `controller/tests/test_discovery_api.py` | `test_discovery_refuses_unauthenticated_development_and_rate_limits_creation` |
| C2 관측 모델과 요약 | `analysis/src/c2hunter_analysis/protocol_observations.py` | `summarize_observations` | `controller/tests/test_c2_observation_contract.py` | `test_summary_of_mixed_observations_preserves_unknown_and_sampled_counts` |
| C2 데이터셋 관측 고정·결과 검증 | `controller/src/c2hunter_controller/observation_publication.py` | `admit_observations` | `controller/tests/test_observation_publication.py` | `test_forged_worker_summary_fails_before_candidate_publication` |
| C2 최초 선정·상한·정책 결합 | `analysis/src/c2hunter_analysis/policy_trace.py` | `build_policy_trace` | `controller/tests/test_c2_policy_trace.py` | `test_trace_binds_job_and_saved_policy_not_just_counts` |
| C2 정책 결과 검증과 공개 범위 | `controller/src/c2hunter_controller/policy_publication.py` | `admit_policy` | `controller/tests/test_c2_policy_publication.py` | `test_incompatible_result_is_terminal_without_partial_publication` |
| Python 복잡도와 크기 | `tools/check_maintainability.py` | `violations` | `controller/tests/test_maintainability_gate.py` | `test_only_one_unmodified_move_can_inherit_debt` |
| Controller 의존성 | `tools/check_controller_structure.py` | `check_structure` | `controller/tests/test_controller_structure.py` | `test_controller_cannot_import_app_at_runtime` |
| 실DB 계약 실행 | `tools/repository_contracts.py` | `run_matrix` | `controller/tests/test_repository_contracts_gate.py` | `test_launcher_requires_complete_passing_collection_and_private_fixture` |
| 앱 자원 조립과 라우터 등록 순서 | `controller/src/c2hunter_controller/app.py` | `create_app` | `controller/tests/test_controller_route_contract.py` | `test_effective_route_inventory` |
| 보안·요청 관측 미들웨어와 HTTP 오류 응답 | `controller/src/c2hunter_controller/controller_http.py` | `install_http_boundary` | `controller/tests/test_operational_sensor_api.py` | `test_health_readiness_metrics_and_structured_validation_error` |
| 앱별 메트릭 등록과 관측 실패 격리 | `controller/src/c2hunter_controller/controller_metrics.py` | `bind_metrics` | `controller/tests/test_ai_analysis_api.py` | `test_ai_metrics_failure_does_not_fail_enqueue` |
| 메모리 목록의 페이지 분할과 전체 건수 | `controller/src/c2hunter_controller/api_pagination.py` | `_page` | `controller/tests/test_analysis_jobs_router.py` | `test_list_projects_only_the_requested_page_and_detail_uses_summary` |
| 개발용 로그인 허용 여부와 세션 발급 | `controller/src/c2hunter_controller/dev_login_api.py` | `dev_login_router` | `controller/tests/test_web_api_contract.py` | `test_development_login_is_disabled_by_default_and_explicit_when_enabled` |
| 센서 등록·인증 토큰 해시 | `controller/src/c2hunter_controller/sensor_identity.py` | `_token_hash` | `controller/tests/test_sensor_gateway_api.py` | `test_enrollment_returns_secret_once_and_persists_only_hash` |
| 센서 등록 요청 발급·조회·철회·수락 | `controller/src/c2hunter_controller/enrollments_api.py` | `enrollments_router` | `controller/tests/test_sensor_gateway_api.py` | `test_enrollment_returns_secret_once_and_persists_only_hash` |
| 센서 설정·자격 증명·heartbeat·flow 수집·PCAP 전송 | `controller/src/c2hunter_controller/sensors_api.py` | `sensors_router` | `controller/tests/test_sensor_gateway_api.py` | `test_sensor_pcap_upload_is_authenticated_idempotent_listed_and_downloadable` |
| 읽기 전용 대시보드와 heartbeat 제한 시간 전달 | `controller/src/c2hunter_controller/dashboard_api.py` | `dashboard_router` | `controller/tests/test_dashboard_router.py` | `test_dashboard_registered_from_a_read_only_router` |
| PostgreSQL 대시보드 전용 연결·대기 제한·종료 | `controller/src/c2hunter_controller/dashboard_lane.py` | `DashboardLane` | `controller/tests/test_dashboard_lane.py` | `test_postgres_dashboard_isolation_and_snapshot` |
| PostgreSQL 작업별 후보 정렬 키·선택 원문 조회 | `controller/src/c2hunter_controller/job_candidate_window.py` | `postgres_window` | `controller/tests/test_job_candidate_page.py` | `test_job_candidate_page_hydrates_only_selected_postgres_rows` |
| 대시보드 증분 집계 오프라인 비교 | `tools/benchmark/benchmark_dashboard_shadow.py` | `Shadow` | `controller/tests/test_dashboard_benchmarks.py` | `test_dashboard_shadow_comparisons` |
| 증분 집계 동률·무효화·시간 경계 회귀 | `tools/benchmark/test_dashboard_shadow.py` | `DashboardShadowTest` | `controller/tests/test_dashboard_benchmarks.py` | `test_dashboard_shadow_comparisons` |
| SQLite 일괄 쓰기·인증 풀·감사 대기 계측 | `tools/benchmark/benchmark_dashboard_contention.py` | `run` | `controller/tests/test_dashboard_benchmarks.py` | `test_dashboard_sqlite_contention_and_readback` |
| 감사 대기 계측·저장 결과 재확인 회귀 | `tools/benchmark/test_dashboard_contention.py` | `ContentionTest` | `controller/tests/test_dashboard_benchmarks.py` | `test_dashboard_sqlite_contention_and_readback` |
| 서명 관리 HTTP와 삭제 결과 매핑 | `controller/src/c2hunter_controller/payload_signatures_api.py` | `payload_signature_router` | `controller/tests/test_repository_contracts.py` | `test_signature_delete_http` |
| 작업 생성·조회와 재분석의 라우터 등록 그룹 | `controller/src/c2hunter_controller/analysis_jobs_api.py` | `analysis_jobs_routers` | `controller/tests/test_analysis_jobs_router.py` | `test_registration_groups_keep_names_and_order` |
| 요청 동일성·멱등 재시도와 정상 참조 스냅샷 | `controller/src/c2hunter_controller/analysis_job_requests.py` | `RequestIdentity` | `controller/tests/test_analysis_jobs_router.py` | `test_ordinary_ddos_replay_preserves_omission_and_checks_reference_before_binding` |
| 작업 목록 요약과 일반 요청의 센서 검증·예약·실행 선택 | `controller/src/c2hunter_controller/analysis_job_service.py` | `create_job` | `controller/tests/test_analysis_jobs_router.py` | `test_sensor_admission_precedes_allocation_and_historical_dispatch` |
| 이력 페이지 선택·경고를 보존하는 목록 전용 응답 | `controller/src/c2hunter_controller/job_history.py` | `history_row` | `controller/tests/test_repository_contracts.py` | `test_history_page_and_compact_report_contract` |
| 대시보드 집계와 우선 후보 5건의 분리 조회 | `controller/src/c2hunter_controller/_dashboard_storage.py` | `sqlite_dashboard` | `controller/tests/test_repository_contracts.py` | `test_dashboard_projection_contract` |
| 단일 요청 PCAP 파싱·예약·저장·전송 | `controller/src/c2hunter_controller/analysis_job_binary.py` | `create_job` | `controller/tests/test_analysis_jobs_router.py` | `test_binary_only_winner_enqueues_after_metadata_save` |
| 단계별 PCAP 업로드의 크기 제한과 원본 확정 | `controller/src/c2hunter_controller/analysis_job_upload.py` | `upload_capture` | `controller/tests/test_analysis_jobs_router.py` | `test_staged_capture_is_immutable_and_retries_do_not_republish` |
| 재분석 원본·옵션 검증과 자식 작업 예약 | `controller/src/c2hunter_controller/reanalysis_service.py` | `reanalyze` | `controller/tests/test_analysis_jobs_router.py` | `test_reanalysis_durable_winner_only_and_reservation_loser_conflict` |
| LIVE 참여·필터 충돌 정책과 snapshot 전달 불확실성 경고 | `controller/src/c2hunter_controller/live_capture_policy.py` | `attach_live_capture_delivery` | `controller/tests/test_c2_capture_completeness.py` | `test_legacy_sensor_analysis_success_retains_unconfirmed_capture` |
| 배치 원문 검증·저장용 레코드 정규화 | `controller/src/c2hunter_controller/flow_batch_delivery.py` | `decode_delivery_batch` | `controller/tests/test_flow_batch_delivery.py` | `test_actual_go_wire_projects_through_existing_models` |
| 선언된 스트림 범위의 미도착·예약·검증 집계 | `controller/src/c2hunter_controller/capture_census.py` | `summarize_stream` | `controller/tests/test_capture_census.py` | `test_late_middle_reservation_then_verification_give_independent_snapshots` |
| LIVE 배치 예약·정확한 재조회와 검증 | `controller/src/c2hunter_controller/capture_delivery_store.py` | `CaptureDeliveryStore` | `controller/tests/test_capture_delivery_store.py` | `test_exact_go_body_replay_uses_committed_slot_without_changing_job` |
| 센서 협상·스트림 제어·검증된 배치 응답 | `controller/src/c2hunter_controller/capture_ingress.py` | `ingest` | `controller/tests/test_live_delivery_http.py` | `test_custody_requires_negotiation_and_exact_ack` |
| LIVE 범위별 검증 레코드 선택·전달 상태 | `controller/src/c2hunter_controller/capture_snapshot.py` | `select_capture` | `controller/tests/test_live_delivery_http.py` | `test_exact_range_restores_records_without_another_jobs_identical_flow` |
| LIVE 수집 창 경계와 나노초 판정 | `controller/src/c2hunter_controller/_capture_time.py` | `within_window` | `controller/tests/test_capture_window_nanoseconds.py` | `test_inclusive_end_does_not_round_down` |
| LIVE 작업별 방향·프로토콜 선택 | `controller/src/c2hunter_controller/live_capture_scope.py` | `CaptureScope` | `controller/tests/test_live_capture_scope.py` | `test_controller_rechecks_verified_rows` |
| 분석 결과 게시 시 사용자 편집 이력 보존 | `controller/src/c2hunter_controller/_job_lifecycle.py` | `terminal_metadata` | `controller/tests/test_live_lifecycle_fences.py` | `test_result_read_before_patch_keeps_analyst_history` |
| 재분석 원본의 동결 상태·레코드 일치 확인 | `controller/src/c2hunter_controller/retained_job_snapshot.py` | `retained_job` | `controller/tests/test_live_lifecycle_fences.py` | `test_reanalysis_requires_coherent_frozen_delivery_and_parts` |
| 동결 데이터셋 전송과 대기 중인 작업 복구 | `controller/src/c2hunter_controller/snapshot_dispatch.py` | `PendingDispatch` | `controller/tests/test_snapshot_dispatch_recovery.py` | `test_live_due_recovers_only_the_frozen_snapshot` |
| LIVE 상태 전이와 데이터셋·전달 버전 동시 확정 | `controller/src/c2hunter_controller/capture_publication.py` | `publish_capture` | `controller/tests/test_capture_publication.py` | `test_concurrent_freeze_has_one_winner_and_no_partial_visibility` |
| 작업별 비공개 전달 상태의 저장·트랜잭션 소유 | `controller/src/c2hunter_controller/_capture_delivery_rows.py` | `transaction` | `controller/tests/test_capture_delivery_store.py` | `test_verification_commit_outcome_is_recovered_by_exact_retry` |
| 정책 스냅샷·LIVE 진행·PCAP 준비와 worker 전송 | `controller/src/c2hunter_controller/analysis_dispatch.py` | `bind_dispatch` | `controller/tests/test_pcap_preparation_worker.py` | `test_app_exposes_one_durable_preparation_tick` |
| 인라인 분석 실행과 최종 저장 경합 처리 | `controller/src/c2hunter_controller/analysis_execution.py` | `bind_inline_analysis` | `controller/tests/test_inline_publication.py` | `test_inline_returns_terminal_winner_without_replacement` |
| 인라인·worker 공통 DDoS 보고서 검증과 요약 | `controller/src/c2hunter_controller/analysis_report.py` | `_validated_ddos_report` | `controller/tests/test_ddos_attack_api.py` | `test_controller_rejects_malformed_worker_ddos_report` |
| 작업 예약·최종 저장과 감사 기록 연결 | `controller/src/c2hunter_controller/job_publication.py` | `bind_publication` | `controller/tests/test_account_auth_app_jobs.py` | `test_analysis_reserves_before_publication_and_inline_terminal` |
| worker 결과 처리·ACK와 기한이 된 LIVE 작업 전환 | `controller/src/c2hunter_controller/result_publication.py` | `bind_results` | `controller/tests/test_result_publication_callers.py` | `test_controller_cas_loser_acks_without_enriching` |
| 작업별 탐지 지침·메타데이터 수정·취소·삭제 | `controller/src/c2hunter_controller/job_actions_api.py` | `job_actions_router` | `controller/tests/test_analysis_history_pcap_api.py` | `test_analysis_history_can_update_metadata_and_delete_terminal_job` |
| 작업별 flow 조회·payload 미리보기·라벨 | `controller/src/c2hunter_controller/job_flows_api.py` | `job_flows_router` | `controller/tests/test_flow_review.py` | `test_flow_api_accepts_repeated_include_and_exclude_filters` |
| Flow 판정의 개발용 편입 승인·버전 이력 검증 | `controller/src/c2hunter_controller/development_feedback.py` | `reviewed_label` | `controller/tests/test_development_feedback.py` | `test_approval_versions_survive_reopen_without_enabling_an_operational_signature` |
| 작업별 후보 목록·상세와 이력 결합 | `controller/src/c2hunter_controller/job_candidates_api.py` | `job_candidates_router` | `controller/tests/test_candidate_enrichment_api.py` | `test_analysis_candidate_list_reads_only_selected_workflow_records` |
| AI 실행·평가·피드백·산출물 HTTP | `controller/src/c2hunter_controller/ai_runs_api.py` | `ai_runs_router` | `controller/tests/test_ai_analysis_api.py` | `test_ai_run_api_completes_lists_and_exposes_validated_assessment` |
| AI 실행 생성 검증과 인라인·큐 전달 | `controller/src/c2hunter_controller/ai_run_service.py` | `build_run_creator` | `controller/tests/test_ai_analysis_api.py` | `test_ai_run_api_enqueues_reference_without_model_payload` |
| 전역 후보 목록·일괄 처리·개별 작업 라우터 | `controller/src/c2hunter_controller/candidates_api.py` | `candidate_router` | `controller/tests/test_candidates_router.py` | `test_global_candidates_are_registered_by_their_router` |
| 후보 DB 페이지 조회와 파생 조건별 필터·정렬 | `controller/src/c2hunter_controller/candidate_query.py` | `list_candidates` | `controller/tests/test_candidate_enrichment_api.py` | `test_default_candidate_list_uses_repository_page_query` |
| 후보 판단·조치·일괄 처리와 수동 외부 연동 | `controller/src/c2hunter_controller/candidate_workflow_service.py` | `create_candidate_bulk_operation` | `controller/tests/test_candidate_enrichment_api.py` | `test_candidate_bulk_verdict_returns_item_level_partial_results` |
| 후보 enrichment 예약과 자동 조치·관리 등록 | `controller/src/c2hunter_controller/candidate_automation.py` | `bind_candidate_automation` | `controller/tests/test_candidate_enrichment_api.py` | `test_new_candidates_are_automatically_enriched_when_integrations_are_configured` |
| 연동 설정·클라이언트 선택과 외부 요청 직렬화 | `controller/src/c2hunter_controller/integration_policy.py` | `bind_integrations` | `controller/tests/test_candidate_enrichment_api.py` | `test_external_ti_requests_are_serialized_with_configured_delay` |
| 연동 설정 조회·버전 조건부 저장과 실행 세대 교체 요청 | `controller/src/c2hunter_controller/integration_settings_api.py` | `settings_write_router` | `controller/tests/test_candidate_enrichment_failures.py` | `test_factory_failure_precedes_persistent_settings_change` |
| PCAP 내보내기 HTTP 경로와 의존성 연결 | `controller/src/c2hunter_controller/pcap_exports_api.py` | `pcap_exports_router` | `controller/tests/test_pcap_exports_router.py` | `test_router_keeps_route_names_order_and_read_only_repository_port` |
| 내보내기 소유자 확인·상태 조회·취소 | `controller/src/c2hunter_controller/pcap_export_http_access.py` | `ExportAccess` | `controller/tests/test_pcap_exports_router.py` | `test_status_prefers_owned_lifecycle_over_legacy_metadata` |
| 내보내기 재시도·원본 검증과 큐 등록 | `controller/src/c2hunter_controller/pcap_export_http_create.py` | `create_export` | `controller/tests/test_pcap_exports_router.py` | `test_async_replay_precedes_snapshot_and_preserves_location_and_retry_headers` |
| 동기 내보내기 대기·완료·실패 시 임시 산출물 정리 | `controller/src/c2hunter_controller/pcap_export_http_sync.py` | `SyncExecution` | `controller/tests/test_pcap_exports_router.py` | `test_sync_failure_terminalizes_then_compensates_only_staged_artifacts` |
| 다운로드 권한·무결성 검사와 임시 파일 스트리밍 | `controller/src/c2hunter_controller/pcap_export_http_download.py` | `download_export` | `controller/tests/test_pcap_exports_router.py` | `test_authorized_download_preserves_io_specific_headers_and_closes_spool` |
| 내보내기 원본 목록과 요청 전체 스캔 한도 | `controller/src/c2hunter_controller/pcap_export_scan.py` | `ExportScan` | `controller/tests/test_pcap_export_parity.py` | `test_segment_budget_is_request_wide` |
| 호환 저장소 프로토콜 합성과 Memory·SQLite 구현 조립 | `controller/src/c2hunter_controller/repositories.py` | `Repository` | `controller/tests/test_repository_ports.py` | `test_facade_composes_disjoint_storage_capabilities` |
| 서명·작업·후보 등 기능별 저장 계약과 소비자용 조합 | `controller/src/c2hunter_controller/repository_ports.py` | `SignatureStore` | `controller/tests/test_repository_ports.py` | `test_signature_router_consumes_only_the_four_signature_operations` |
| baseline·캡처·인덱스·AI 도메인 타입을 쓰는 저장 계약 | `controller/src/c2hunter_controller/repository_domain_ports.py` | `CaptureStore` | `controller/tests/test_repository_ports.py` | `test_facade_composes_disjoint_storage_capabilities` |
| 백엔드 표식 타입으로 구현 계열과 하위 클래스 판별 | `controller/src/c2hunter_controller/repository_backend.py` | `backend_kind` | `controller/tests/test_backend_injection.py` | `test_investigation_backend_is_nominal_and_preserves_subclasses` |
| 크기가 제한된 캡처 읽기와 스트림 해제 | `controller/src/c2hunter_controller/capture_source.py` | `CaptureSource` | `controller/tests/test_repository_capture_streams.py` | `test_capture_source_close_keeps_close_error_primary_and_releases_once` |
| 캡처 준비 임대·내보내기 스냅샷·인덱스 원본 일치 검사 | `controller/src/c2hunter_controller/_capture_policy.py` | `_claim_pcap_preparation_metadata` | `controller/tests/test_pcap_preparation_worker.py` | `test_pcap_preparation_claim_is_exclusive_until_lease_expires` |
| Memory 작업·캡처·구조 인덱스와 내보내기 큐 | `controller/src/c2hunter_controller/memory_repository.py` | `MemoryJobStorage` | `controller/tests/test_local_repository_boundaries.py` | `test_local_job_storage_has_no_facade_dependency` |
| SQLite 작업·결과 공개·캡처와 내보내기 큐 | `controller/src/c2hunter_controller/sqlite_repository.py` | `SQLiteJobStorage` | `controller/tests/test_sqlite_job_atomicity.py` | `test_sql_failure_after_each_job_part_rolls_back` |
| SQLite 연결 초기화·마이그레이션과 작업 구성 요소 쓰기 | `controller/src/c2hunter_controller/_sqlite_objects.py` | `SQLiteObjectStore` | `controller/tests/test_local_repository_boundaries.py` | `test_sqlite_initialize_and_structural_operations_have_distinct_owners` |
| SQLite 구조 인덱스 준비·공개·조회 | `controller/src/c2hunter_controller/_sqlite_structural_index.py` | `SQLiteStructuralStorage` | `controller/tests/test_local_repository_boundaries.py` | `test_sqlite_initialize_and_structural_operations_have_distinct_owners` |
| Memory·SQLite LIVE 세그먼트 큐와 구조 인덱스 공개 | `controller/src/c2hunter_controller/_live_index_storage.py` | `LiveIndexOperations` | `controller/tests/test_index_storage_boundaries.py` | `test_one_owner_for_each_local_index_domain` |
| Memory·SQLite posting 큐와 인덱스 세대 공개·조회 | `controller/src/c2hunter_controller/_posting_index_storage.py` | `PostingIndexRepositoryMixin` | `controller/tests/test_index_storage_boundaries.py` | `test_one_owner_for_each_local_index_domain` |
| PostgreSQL 구현 조립·연결과 공유 cursor의 트랜잭션 소유권 | `controller/src/c2hunter_controller/production.py` | `PostgresRepository` | `controller/tests/test_postgres_extraction.py` | `test_storage_implementation_resolves_before_repository_stubs` |
| MinIO 캡처·산출물 객체 읽기·쓰기·삭제 | `controller/src/c2hunter_controller/minio_blob_store.py` | `MinioBlobStore` | `controller/tests/test_production.py` | `test_minio_open_stream_reads_bounded_chunks_and_releases_once` |
| PostgreSQL 공통 세션 계약·공유 연결 직렬화·복사 훅 | `controller/src/c2hunter_controller/_postgres_session.py` | `PostgresSession` | `controller/tests/test_postgres_extraction.py` | `test_copy_hook_replaced_during_nested_audit_preserves_owner` |
| PostgreSQL 명시적 스키마 초기화와 마이그레이션 | `controller/src/c2hunter_controller/_postgres_schema.py` | `PostgresSchemaMixin` | `controller/tests/test_production_boundaries.py` | `test_migration_uses_late_hooks_and_leaves_runtime_connection_alone` |
| PostgreSQL 센서 설정·등록·상태와 불변 PCAP 세그먼트 | `controller/src/c2hunter_controller/_postgres_sensor_storage.py` | `PostgresSensorStorage` | `controller/tests/test_pcap_offset_index_postgres.py` | `test_postgres_sensor_upload_uses_immutable_key_without_repository_lock` |
| PostgreSQL 멱등 작업 생성·메타데이터와 분할 flow 저장 | `controller/src/c2hunter_controller/_postgres_job_storage.py` | `PostgresJobStorage` | `controller/tests/test_reanalysis_reservation_admission.py` | `test_postgres_adapter_calls_auth_after_tentative_claim_before_parts` |
| PostgreSQL 캡처 버전 확정·범위 읽기와 실패한 업로드 정리 | `controller/src/c2hunter_controller/_postgres_job_capture.py` | `PostgresJobCapture` | `controller/tests/test_pcap_offset_index_postgres.py` | `test_postgres_ambiguous_commit_never_compensates_committed_capture_winner` |
| PostgreSQL 준비 작업 임대·갱신과 처리 결과 확정 | `controller/src/c2hunter_controller/_postgres_job_preparation.py` | `PostgresJobPreparation` | `controller/tests/test_postgres_empty_flow_persistence.py` | `test_denied_preparation_never_writes_empty_marker` |
| PostgreSQL 시작·종료 상태 전이와 후보 결과의 원자적 공개 | `controller/src/c2hunter_controller/_postgres_job_publication.py` | `PostgresJobPublication` | `controller/tests/test_result_publication.py` | `test_first_success_preserves_parts_and_duplicate_keeps_analyst_edit` |
| PostgreSQL 작업 삭제 제한과 커밋 후 객체 정리 | `controller/src/c2hunter_controller/_postgres_job_deletion.py` | `PostgresJobDeletion` | `controller/tests/test_production.py` | `test_delete_job_refuses_active_postgresql_ai_run` |
| PostgreSQL LIVE 큐와 구조 인덱스 준비·공개·조회 | `controller/src/c2hunter_controller/_postgres_index_storage.py` | `PostgresIndexStorage` | `controller/tests/test_postgres_extraction_live.py` | `test_live_late_cas_loss_rolls_back_then_writer_can_retry` |
| PostgreSQL posting 행 변환과 원본별 잠금 순서 | `controller/src/c2hunter_controller/_postgres_posting_rows.py` | `PostgresPostingRows` | `controller/tests/test_pcap_posting_index_postgres.py` | `test_postgres_job_deletion_removes_exact_posting_lifecycle_before_blob_cleanup` |
| PostgreSQL posting 요청·작업 임대·복구 | `controller/src/c2hunter_controller/_postgres_posting_queue.py` | `PostgresPostingQueue` | `controller/tests/test_pcap_posting_index_postgres.py` | `test_postgres_request_and_claim_use_database_clock_and_skip_locked` |
| PostgreSQL posting 세대별 청크 저장·공개·조회·중단 | `controller/src/c2hunter_controller/_postgres_posting_storage.py` | `PostgresPostingStorage` | `controller/tests/test_pcap_posting_index_postgres.py` | `test_postgres_publication_checks_every_mutation_rowcount_and_lock_order` |
| PostgreSQL 내보내기 등록·임대·완료·보존 기간 처리 | `controller/src/c2hunter_controller/_postgres_export_queue.py` | `PostgresExportQueue` | `controller/tests/test_pcap_export_postgres_matrix.py` | `test_postgres_claim_uses_skip_locked_and_attempt_token_cas_updates` |
| PostgreSQL 내보내기 산출물 공개·스트리밍과 실패한 객체 정리 | `controller/src/c2hunter_controller/_postgres_export_artifacts.py` | `PostgresExportArtifacts` | `controller/tests/test_production.py` | `test_postgres_publication_failure_compensates_uploaded_object` |

## 의존성 방향

```text
Controller app (자원 구성·등록 및 콜백 주입)
  ├─ controller_http / controller_metrics / operations_api
  ├─ app_lifespan → auth_retention / candidate_enrichment_runtime
  ├─ dashboard_api → dashboard_read → candidate_read
  ├─ candidates_api → candidate_query / candidate_workflow_service → candidate_read
  ├─ integration_policy → integrations
  ├─ candidate_automation / integration_settings_api → candidate_enrichment_runtime
  ├─ analysis_jobs_api → analysis_job_service / analysis_job_binary / analysis_job_upload / reanalysis_service
  ├─ analysis_dispatch → live_capture_policy / pcap_preparation_worker
  ├─ analysis_execution / result_publication → analysis_report / job_publication (주입)
  ├─ result_publication → c2_result_admission → analysis.candidate_selection
  ├─ ai_runs_api → ai_run_service
  ├─ pcap_exports_api → pcap_export_http_create → pcap_export_http_sync → pcap_export_service → pcap_export_scan
  └─ pcap_exports_api → pcap_export_http_download → pcap_export_http_access
Controller jobs / Worker analysis → analysis.c2_input → analysis.domain

저장소 소비자 → 필요한 repository_ports / repository_domain_ports 조합
repositories.Repository → 호환용 전체 포트 합성
repositories.MemoryRepository → memory_repository
repositories.SQLiteRepository → _sqlite_structural_index → sqlite_repository → _sqlite_objects
Memory / SQLite → _live_index_storage / _posting_index_storage
production.PostgresRepository → _postgres_schema / _postgres_job_* / _postgres_sensor_storage
                            → _postgres_index_storage / _postgres_posting_* / _postgres_export_*
세 구현 → _detector_preset_storage / _candidate_workflow_storage / _candidate_result_storage

Analysis detector registry
  ├─ detector_beacons → _detector_common → domain / tcp_sessions
  └─ other detectors
Analysis scoring → domain
Offline protocol_behavior → protocol_capture / _protocol_policy / c2_input / tcp_sessions
  ├─ detector_dns → _dns_message
  └─ detector_protocol_behavior → _protocol_connections / _protocol_http / _protocol_tls
Offline service_history → _service_admission → historical_ai_builder / historical_source / historical_generation
  ├─ _service_dns → protocol_capture / _dns_message
  ├─ service_relations → behavior_baseline / service_scoring / tcp_sessions
  └─ service_windows → beacon_streams / beacon_windows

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
- `create_app`은 기능별 라우터를 순서대로 포함한다. 작업 생성과 재분석, 후보 목록과 개별
  작업처럼 같은 기능의 등록을 나눠 둔 곳은 경로 우선순위도 확인한다. `operations_api`는
  준비 상태 검사 함수를 주입받아 요청마다 호출하며, 저장소 구현을 선택하지 않는다.
- `Repository`는 호환용 프로토콜이다. 소비자는 필요한 포트만 조합한다. 구현 계열을
  구별할 때는 `repository_backend.backend_kind`가 표식 클래스를 검사한다. 포트 메서드나
  임의 속성이 있다는 이유로 특정 DB로 판단하지 않는다.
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
- `c2_result_admission`은 후보와 selection metadata를 반환한다. `result_publication`은 이를
  job에 반영하고 `job_publication`에서 주입받은 함수로 저장·감사를 처리한다. 완료 경쟁에서
  이긴 C2 결과만 enrichment를 예약한다. 패자는 예약 없이 ACK하고, 저장 예외 시 ACK하지
  않는다. 누락·이미 종료된 작업과 시작 이벤트의 ACK 분기도 따로 유지한다.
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

- SQLite의 범용 객체 저장과 서명 삭제는 직접 시작한 트랜잭션만 완료한다. 서명 PATCH의
  UPDATE나 COMMIT이 실패하면 직접 시작한 쓰기를 롤백한다. 이후 DELETE의 성공은 독립
  reader와 재개방으로 확인한다. 호출자가 이미 연 트랜잭션의 완료는 호출자 책임이다.
- `_sqlite_write`는 같은 연결에서 앞선 쓰기가 남긴 트랜잭션을 호출자가 연 것으로
  오인하지 않도록 각 독립 쓰기 경계에서 실패를 정리한다. 허용 목록 삭제·감사 기록도
  이 경계를 사용한다. 캡처 저장·미공개 내보내기 일괄 정리·LIVE 인덱스 큐 변경이
  호출자 트랜잭션을 빌리면 SAVEPOINT로 해당 작업만 되돌린다. 내보내기 보상은
  별도 `BEGIN IMMEDIATE`가 필요하므로 이미 열린 트랜잭션에서는 거부한다.
- SQLite LIVE 인덱스 게시가 `BEGIN IMMEDIATE`에 성공하면 staging 읽기부터 게시까지
  같은 트랜잭션을 사용한다. 거부·오류 시 롤백하고, BEGIN 자체가 실패한 경우에는
  호출자의 트랜잭션을 변경하지 않는다.
- `FastAPI(lifespan=controller_lifespan)`은 router include 전에 설정한다. framework의 child
  lifespan/state 합성을 유지하고, legacy startup/shutdown 리스트를 다시 실행하지 않는다.
  `app.state.lifecycle`은 고정된 여섯 종류의 owner를 조립한다. 앱은 각 owner와 콜백을
  연결하고 `app_lifespan`은 시작·종료 순서를 관리한다.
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
  runtime owner가 관리한다. `integration_policy`는 설정 해석·provider 선택과 요청 직렬화를,
  `candidate_automation`은 예약·자동 조치와 관리 등록을 맡는다. ticket은 원래
  세대의 permit을 한 번만 반환하며, borrowed primary repository는 닫지 않는다.
- 종료는 admission fence/cancel, 기존 shared request gate/result consumer 정지, pools drain,
  worker repository close의 기존 순서를 따른다. callback 등록/cancel과 drain을 소유권 lock
  안으로 옮기지 않는다. 이는 임의 provider를 강제 중단하거나 bounded shutdown을 보장하지 않는다.
- Enrichment generation은 pending 저장 후 선택한다. native submit 전에 ticket을 등록하고,
  drain은 pre-fence admission·callback 설치·finalizer가 끝나기 전 완료를 반환하지 않는다.
  submit이 enqueue 후 실패해도 aborted wrapper는 provider를 실행하지 않는다. 실패한 세대는
  fence하며 자동 재제출하지 않는다. 명시적 설정 변경으로 같은 크기의 새 세대를 만들 수 있다.
- `integration_settings_api`는 버전 조건부 저장 함수를 `CandidateEnrichmentRuntime.configure`에
  전달한다. 같은 app 안에서 prepare → versioned CAS-save → publish를 직렬화한다.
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
  바꾸지 않는다. SQLite MISP claim과 preset 삭제는 단순 추출 이후 실패 처리를 보완했다.
  독립 실행 중 SQL이나 COMMIT이 실패하면 잠금을 놓기 전에 롤백하고, 호출자가 이미
  시작한 트랜잭션은 완료하지 않는다.

### 후보 결과 저장·조회

- `_candidate_result_storage.py`는 Memory/SQLite/PostgreSQL의 `save_candidates`,
  `get_candidates`, `get_candidate`, `query_candidates`, `query_candidate_page`,
  `query_candidate_refs`, `list_candidate_sets` 구현을 소유한다. 공개 repository signature와
  Protocol은 유지하며, API의 public projection은 계속 `candidate_read.py`가 담당한다.
- 단순 결과 replacement는 job 완료 publication이 아니다. `complete_job_with_candidates`의
  검증·CAS·원자적 저장은 Memory의 `repositories.MemoryRepository`, SQLite의
  `sqlite_repository.SQLiteJobStorage`, PostgreSQL의 `_postgres_job_publication.PostgresJobPublication`이
  맡는다. 작업 삭제와 export/AI 경합 처리는 각각 `memory_repository`, `sqlite_repository`,
  `_postgres_job_deletion`을 확인한다. workflow의 변경·판단·이력·집계도 result helper로 합치지 않는다.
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

# 수동 조사: 응답 검증·화면·실제 Python 응답과의 대조(web/tests/discovery_review_fixture.py)
npm --prefix web run test:unit -- \
  tests/discoveryQueue.test.ts \
  tests/DiscoveryQueue.test.tsx \
  tests/DiscoveryReviewParity.test.ts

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
  controller/tests/test_module_owners.py \
  controller/tests/test_maintainability_gate.py \
  controller/tests/test_controller_structure.py \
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

`make lint`는 기존 Analysis 검사와 함께 Controller의 런타임 역참조·신규 순환,
Python 복잡도와 크기를 검사한다. 기존 간선은 `tools/check_controller_structure.py`에
기록한 범위만 유지한다. 하위 모듈을 가져올 때 실행되는 외부 패키지의 `__init__.py`도
순환 검사에 포함한다. 구현 클래스의 직접 참조, 모듈 별칭을 통한 선택과 명시적 재노출을
추적한다. 명시적 모듈 대입과 import로 연결된 별칭은 더 이상 새 연결이 나오지 않을 때까지
전파한 뒤 검사한다. 이 연결을 런타임 순환 간선으로 추가하지 않는다.
`minio_blob_store`의 도우미는 허용하되 별표 import는 금지한다.
동적 import나 임의의 Python 이름 바인딩 전반을 차단하는 보안 경계는 아니다.
`controller/tests/test_module_owners.py`는 두 표의 Python 경로와 검증 대상 표의 모듈별
진입점·시험 함수 정의를 AST로 확인한다. `controller/src/c2hunter_controller/`와 `tools/`에서
아래 고정 기준선에 없는 Python 모듈은 이 표에 한 행씩 등록한다. 파일 시스템을 직접 비교해
미추적 추가 파일과 커밋된 파일을 똑같이 검사한다. Controller 패키지 바로 아래의
`app_{BASE,LOCAL,REMOTE,BACKUP}_숫자.py` 병합 사본은 제외한다. 설명의 정확성과 시험이
해당 책임을 실제로 검증하는지는 코드 리뷰에서 확인한다.

`tools/maintainability_baseline.json`은 0855558의 고정 기록이다. `comparison`은
중첩 정의를 제외하고 `all`은 포함한다. 두 배열은 함수 수, CC 11~20, 21~40, 40 초과 순이다.
`functions`의 값은 [CC, def부터 마지막 줄까지 길이]다. 산식은 검사기 `decisions` 기준이며
Ruff의 C901과 섞지 않는다. 비교 범위와 리뷰 기준은 [기여 방법](../CONTRIBUTING.md)을 따른다.

전체 HTTP 스냅샷은 `controller/tests/fixtures/controller_openapi.json`에 있다. 정책과
실제 등록 목록을 별도로 검증한다. 의도한 API 변경만 전체 diff 검토 후 갱신한다.
`make test-repository-contracts`는 기존 후보 저장·판단·preset·publication과 서명 삭제를
전용 PostgreSQL에서 확인한다. 보통의 로컬 pytest에서 PG가 생략된 결과는 대체 증거가 아니다.
SQLite는 로컬 분석 worker의 파일 기반 실행 경로에 필요하다. 계정용 SQLite와 구분한다.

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
전역 generation/capacity 상한과 worker persistence/crash 복구는 별도 계약이 필요한 후속 과제다.
소유권 추출이나 일부 실패 보정을 기존의 모든 동시성 문제 해결로 표현하지 않는다.
