"""Closed bounded request DTO and raw flow-review matching compatibility."""

from unittest.mock import patch

import pytest
from pydantic import ValidationError
from test_reanalysis_traffic_selection_api import rerun, selection_world

from c2hunter_controller.reanalysis_selection import MAX_SELECTION_COUNT, SavedTrafficSelection
from c2hunter_controller.schemas import AnalysisParameters, ReanalysisRequest


@pytest.mark.parametrize(
    "field",
    ["source_flow_count", "selected_flow_count", "source_packet_count", "selected_packet_count"],
)
def test_saved_scope_dto_counter_boundary_is_not_a_retained_packet_witness(field):
    # DTO maximum control, separate from the real 120-row worker/packet pipeline fixture.
    scope = {
        "version": "reanalysis-traffic-selection-v1",
        "source_job_id": "original",
        "source_dataset_id": "dataset",
        "include_filters": [],
        "exclude_filters": [],
        "source_flow_count": MAX_SELECTION_COUNT,
        "selected_flow_count": MAX_SELECTION_COUNT,
        "source_packet_count": MAX_SELECTION_COUNT,
        "selected_packet_count": MAX_SELECTION_COUNT,
    }
    assert getattr(SavedTrafficSelection.model_validate(scope), field) == MAX_SELECTION_COUNT
    with pytest.raises(ValidationError):
        SavedTrafficSelection.model_validate({**scope, field: MAX_SELECTION_COUNT + 1})


@pytest.mark.parametrize("protocol", ["ß" * 17, "😀" * 17])
def test_protocol_normalization_cannot_exceed_web_utf16_token_bound(protocol):
    repository, client, root = selection_world()
    with patch.object(
        repository, "get_job", side_effect=AssertionError("unbounded protocol hydrated source")
    ):
        response = rerun(
            client, root, traffic_selection={"include_filters": [{"protocol": protocol}]}
        )
    assert response.status_code == 422


@pytest.mark.parametrize("protocol", ["ß" * 16, "😀" * 16])
def test_protocol_exact_utf16_normalized_bound_is_admitted(protocol):
    request = ReanalysisRequest.model_validate(
        {
            "idempotency_key": "unicode-bound",
            "traffic_selection": {"include_filters": [{"protocol": protocol}]},
        }
    )
    assert request.traffic_selection.include_filters[0].protocol == protocol.upper()


def test_normalized_scoped_endpoint_is_bounded_after_cidr_expansion():
    with pytest.raises(ValidationError):
        ReanalysisRequest.model_validate(
            {
                "idempotency_key": "ip-bound",
                "traffic_selection": {
                    "include_filters": [{"candidate_ip": "fe80::1%" + "a" * 120}]
                },
            }
        )
    admitted = ReanalysisRequest.model_validate(
        {
            "idempotency_key": "ip-bound",
            "traffic_selection": {"include_filters": [{"candidate_ip": "fe80::1%" + "a" * 116}]},
        }
    )
    assert len(admitted.traffic_selection.include_filters[0].candidate_ip) == 128


def test_saved_identity_uses_web_utf16_units_not_python_codepoints():
    scope = {
        "version": "reanalysis-traffic-selection-v1",
        "source_job_id": "😀" * 256,
        "source_dataset_id": "😀" * 256,
        "include_filters": [],
        "exclude_filters": [],
        "source_flow_count": 0,
        "selected_flow_count": 0,
        "source_packet_count": 0,
        "selected_packet_count": 0,
    }
    SavedTrafficSelection.model_validate(scope)
    for field in ("source_job_id", "source_dataset_id"):
        with pytest.raises(ValidationError):
            SavedTrafficSelection.model_validate({**scope, field: "😀" * 257})


@pytest.mark.parametrize(
    "selection",
    [
        None,
        [],
        "",
        0,
        False,
        {"unknown": []},
        {"include_filters": None},
        {"exclude_filters": {}},
        {"include_filters": [{}]},
        {"include_filters": [{"unknown": 443}]},
        {"include_filters": [{"candidate_ip": ""}]},
        {"include_filters": [{"candidate_ip": "not-ip"}]},
        {"include_filters": [{"candidate_ip": "x" * 129}]},
        {"include_filters": [{"protocol": " "}]},
        {"include_filters": [{"protocol": "x" * 33}]},
    ],
)
def test_invalid_selection_rejects_before_source_hydration(selection):
    repository, client, root = selection_world()
    with patch.object(
        repository, "get_job", side_effect=AssertionError("invalid request hydrated source")
    ):
        response = rerun(client, root, traffic_selection=selection)
    assert response.status_code == 422


@pytest.mark.parametrize("field", ["port", "source_port", "destination_port"])
@pytest.mark.parametrize("value", [True, False, "443", 443.0, -1, 65536, [], {}])
def test_selection_ports_require_bounded_json_integers(field, value):
    with pytest.raises(ValidationError):
        ReanalysisRequest.model_validate(
            {
                "idempotency_key": "strict",
                "traffic_selection": {"include_filters": [{field: value}]},
            }
        )


@pytest.mark.parametrize("value", [0, 1, "true", "false", [], {}])
def test_selection_payload_requires_json_boolean(value):
    with pytest.raises(ValidationError):
        ReanalysisRequest.model_validate(
            {
                "idempotency_key": "strict",
                "traffic_selection": {"include_filters": [{"has_payload": value}]},
            }
        )


@pytest.mark.parametrize("field", ["include_filters", "exclude_filters"])
def test_raw_group_limit_precedes_all_member_validation(field):
    other = "exclude_filters" if field == "include_filters" else "include_filters"
    with patch(
        "c2hunter_controller.schemas.ip_network",
        side_effect=AssertionError("over-limit hydrated group"),
    ):
        with pytest.raises(ValidationError):
            ReanalysisRequest.model_validate(
                {
                    "idempotency_key": "limit",
                    "traffic_selection": {
                        other: [{"candidate_ip": "10.0.0.1"}],
                        field: [{"candidate_ip": "10.0.0.1"}] * 21,
                    },
                }
            )
    admitted = ReanalysisRequest.model_validate(
        {"idempotency_key": "limit", "traffic_selection": {field: [{"port": 443}] * 20}}
    )
    assert len(getattr(admitted.traffic_selection, field)) == 20


def test_openapi_selection_is_optional_nonnullable_and_not_shared_analysis_option():
    _, client, _ = selection_world()
    models = client.get("/openapi.json").json()["components"]["schemas"]
    reanalysis = models["ReanalysisRequest"]
    assert "traffic_selection" not in reanalysis["required"]
    field = reanalysis["properties"]["traffic_selection"]
    assert field["$ref"] == "#/components/schemas/ReanalysisTrafficSelection"
    assert "anyOf" not in field
    assert "default" not in field
    assert "traffic_selection" not in AnalysisParameters.model_fields


@pytest.mark.parametrize("address", ["10.0.0.0/30", "2001:db8:1::/64"])
def test_endpoint_cidr_or_groups_and_exclude_precedence_preserve_raw_input(address):
    repository, client, root = selection_world()
    if ":" in address:
        for row in root["flow_records"]:
            host = row["source_ip"].rsplit(".", 1)[1]
            row["source_ip"] = f"2001:db8:1::{host}"
            row["destination_ip"] = "2001:db8:2::77"
        root["internal_networks"] = ["2001:db8:1::/64"]
        repository.save_job(root)
    exclude = "2001:db8:1::1" if ":" in address else "10.0.0.1"
    response = rerun(
        client,
        root,
        traffic_selection={
            "include_filters": [
                {
                    "candidate_ip": address,
                    "protocol": "tcp",
                    "source_port": 50000,
                    "destination_port": 4444,
                    "direction": "OUTBOUND",
                    "has_payload": True,
                },
                {"candidate_ip": exclude},
            ],
            "exclude_filters": [{"candidate_ip": exclude}],
        },
    )
    assert response.status_code == 201, response.text
    child = repository.get_job(response.json()["id"])
    assert child is not None
    expected = [
        row
        for row in root["flow_records"]
        if row["source_ip"] != exclude
        and (":" in address or row["source_ip"] in {"10.0.0.2", "10.0.0.3"})
    ]
    assert child["flow_records"] == expected
    assert len(expected) > 0
