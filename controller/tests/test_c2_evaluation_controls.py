"""Control types are independent labels, never features of the review order."""

from copy import deepcopy

import pytest
from test_c2_evaluation_attribution import evaluate, service_data
from test_c2_evaluation_manifest import encode, prepared_manifest, refresh_digest

from c2hunter_controller.c2_evaluation_manifest import load_manifest


def control(group):
    data = service_data()
    case = data["cases"][0]
    episode = case["episodes"][0]
    episode.update(label="CONFIRMED_BENIGN", control_group=group)
    job = case["job"]
    rows = job["flow_records"]
    if group in {"DNS", "NTP"}:
        port = 53 if group == "DNS" else 123
        episode.update(protocol="UDP", service_port=port)
        job["allowlist"] = [
            {"type": f"TRUSTED_{group}", "value": episode["peer"], "description": "fixture"}
        ]
        for row in rows:
            row["protocol"] = "UDP"
            row["destination_port" if row["direction"] == "OUTBOUND" else "source_port"] = port
            for name in tuple(row):
                if name.startswith("tcp_"):
                    row.pop(name)
    elif group == "BULK_TRANSFER":
        for row in rows:
            row["total_bytes"] = 6_000_000
    elif group != "RECONNECT":
        for row in rows:
            row["domain"] = group.lower() + ".example"
            row["source_port" if row["direction"] == "OUTBOUND" else "destination_port"] = 50000
    return data


@pytest.mark.parametrize(
    "group", ["UPDATE", "MONITORING", "CLOUD_CDN_SAAS", "DNS", "NTP", "BULK_TRANSFER", "RECONNECT"]
)
def test_control_result_never_trains_its_own_priority(group):
    data = control(group)
    report = evaluate(data)
    (row,) = report["miss_ledger"]
    assert row["selected"] and row["control_group"] == group
    assert row["review_context"]["families"] == ["CADENCE"]
    assert row["review_context"]["defer"]
    if group in {"DNS", "NTP", "BULK_TRANSFER", "RECONNECT"}:
        assert group in row["review_context"]["indicators"]
    assert report["metrics"]["benign_controls"][group]["selected"] == 1
    assert report["metrics"]["false_positive_episodes"] == 1
    episode = data["cases"][0]["episodes"][0]
    episode.pop("control_group")
    episode["label"] = "CONFIRMED_C2"
    twin = evaluate(data)
    assert twin["miss_ledger"][0]["review_context"] == row["review_context"]
    assert twin["cases"] == report["cases"]
    assert twin["comparison"]["data_sha256"] != report["comparison"]["data_sha256"]
    assert twin["metrics"]["benign_controls"] == {}


def test_control_group_is_pinned_and_does_not_distinguish_duplicate_episodes():
    data = control("RECONNECT")
    refresh_digest(data["cases"][0])
    prepared_manifest(data)
    case = data["cases"][0]
    episode = case["episodes"][0]
    episode["control_group"] = "UPDATE"
    changed = load_manifest(encode(data))
    with pytest.raises(ValueError, match="identity drift"):
        changed.experiment.validate_cases(changed.cases)
    case["episodes"].append(dict(episode, episode_id="another", control_group="MONITORING"))
    with pytest.raises(ValueError, match="duplicate episode"):
        prepared_manifest(data)
    case["episodes"].pop()
    episode["label"] = "CONFIRMED_C2"
    with pytest.raises(ValueError, match="benign"):
        prepared_manifest(data)


def test_port_evidence_survives_bulk_context_and_is_not_another_cadence_vote():
    data = control("BULK_TRANSFER")
    case = data["cases"][0]
    case["episodes"][0]["service_port"] = 8443
    for row in case["job"]["flow_records"]:
        row["destination_port" if row["direction"] == "OUTBOUND" else "source_port"] = 8443
    row = evaluate(data)["miss_ledger"][0]
    assert row["selected"]
    assert row["review_context"]["families"] == ["CADENCE", "PORT"]
    assert not row["review_context"]["defer"]


def test_same_peer_with_other_service_must_not_be_deferred_as_a_whole():
    data = service_data()
    rows = data["cases"][0]["job"]["flow_records"]
    other = deepcopy(rows[0])
    other.update(destination_port=8080, source_port=61000)
    rows.append(other)
    row = evaluate(data)["miss_ledger"][0]
    assert row["selected"]
    assert row["review_context"]["families"] == ["CADENCE"]
    assert not row["review_context"]["defer"]
