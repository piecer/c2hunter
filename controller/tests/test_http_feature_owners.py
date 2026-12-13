"""Exercise effective route owners and precedence, including included routers."""

from fastapi.routing import iter_route_contexts

from c2hunter_controller.app import create_app
from c2hunter_controller.config import Settings
from c2hunter_controller.repositories import MemoryRepository

FEATURES = {
    "enrollments_api": [
        "create_sensor_enrollment",
        "list_sensor_enrollments",
        "get_sensor_enrollment",
        "revoke_sensor_enrollment",
        "claim_sensor_enrollment",
    ],
    "sensors_api": [
        "get_sensor_configuration",
        "update_sensor_configuration",
        "get_agent_configuration",
        "rotate_sensor_credential",
        "revoke_sensor_credential",
        "register_sensor",
        "heartbeat",
        "ingest_flow_batch",
        "upload_sensor_pcap",
        "list_sensor_pcaps",
        "download_sensor_pcap",
        "list_sensors",
        "get_sensor",
    ],
    "ai_runs_api": [
        "ai_capabilities",
        "create_ai_analysis_run",
        "list_ai_analysis_runs",
        "get_ai_analysis_run",
        "list_ai_run_selection",
        "list_ai_analysis_assessments",
        "get_ai_analysis_assessment",
        "list_ai_feedback",
        "create_ai_feedback",
        "get_ai_analysis_evidence_bundle",
        "list_ai_artifacts",
        "get_ai_artifact",
        "regenerate_ai_artifacts",
        "approve_ai_artifact",
        "reject_ai_artifact",
        "cancel_ai_analysis_run",
    ],
    "job_flows_api": [
        "list_analysis_flows",
        "get_flow_payload_preview",
        "list_job_flow_labels",
        "create_flow_label",
    ],
    "job_actions_api": [
        "get_detection_guidance",
        "update_analysis_job",
        "delete_analysis_job",
        "cancel_analysis_job",
    ],
    "job_candidates_api": ["list_candidates", "get_candidate"],
    "integration_settings_api": ["get_integration_settings", "update_integration_settings"],
    "dev_login_api": ["development_login"],
}


def test_feature_router_ownership_and_order():
    app = create_app(Settings(environment="test"), MemoryRepository())
    routes = [
        route.endpoint
        for route in iter_route_contexts(app.routes)
        if route.path.startswith("/api/v1/")
    ]
    for module, expected in FEATURES.items():
        assert [
            f.__name__ for f in routes if f.__module__ == "c2hunter_controller." + module
        ] == expected, module
