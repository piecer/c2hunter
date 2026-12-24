"""Real detector-to-budget comparisons; only the limit tests use selector-only rows."""

from copy import deepcopy

import pytest
from test_c2_evaluation_attribution import service_data
from test_c2_evaluation_manifest import declare_experiment, encode, refresh_digest

from c2hunter_controller.c2_evaluation import evaluate_manifest
from c2hunter_controller.c2_evaluation_manifest import load_manifest


def competition(limit, *, penalty=25):
    data = service_data()
    case = data["cases"][0]
    job = case["job"]
    job["analysis"].update(max_candidates=limit, high_volume_penalty=penalty)
    # Exercise a score tie via the production volume adjustment, not forged scores.
    seed = job["flow_records"]
    episode = case["episodes"][0]
    job["flow_records"] = []
    case["episodes"] = []
    for i in range(limit + 1):
        peer = f"203.0.113.{i + 1}"
        copy = deepcopy(seed)
        label = deepcopy(episode)
        label.update(peer=peer, episode_id=f"ep-{i}")
        if i == limit:
            label["service_port"] = 8443
        else:
            label.update(label="CONFIRMED_BENIGN", control_group="RECONNECT")
        for row in copy:
            outbound = row["direction"] == "OUTBOUND"
            row["destination_ip" if outbound else "source_ip"] = peer
            if i == limit:
                row["destination_port" if outbound else "source_port"] = 8443
                row["total_bytes"] = 6_000_000
        job["flow_records"].extend(copy)
        case["episodes"].append(label)
    return data


def replay(data, limit):
    refresh_digest(data["cases"][0])
    declare_experiment(data, local_publication=True)
    data["experiment"]["ai_limit"] = limit
    return evaluate_manifest(
        load_manifest(encode(data)), split="VALIDATION", ai_limit=limit, local_publication=True
    )


@pytest.mark.parametrize("limit", range(1, 6))
def test_real_fixed_budget_comparison_keeps_publication_unchanged(limit):
    data = competition(limit)
    report = replay(data, limit)
    case = report["cases"][0]
    labels = report["miss_ledger"]
    newcomer = labels[-1]
    assert newcomer["reason"] == "CANDIDATE_LIMIT"
    assert not newcomer["selected"] and not newcomer["locally_published"]
    assert newcomer["eligible_peer_rank"] == limit + 1
    comparison = case["review_comparison"]
    assert comparison["status"] == "READY"
    assert comparison["review_limit"] == comparison["candidate_limit"] == limit
    assert comparison["eligible_c2"] == limit + 1
    arms = comparison["arms"]
    assert arms["RULE"]["selected"] == case["selected_peers"]
    assert arms["RULE"]["family_counts"] == {"CADENCE": limit}
    for name in ("CONTEXT", "DIVERSE"):
        arm = arms[name]
        assert len(arm["selected"]) == len(set(arm["selected"])) == limit
        assert arm["gained"] == [newcomer["peer"]]
        assert arm["displaced"] == [labels[-2]["peer"]]
        assert arm["family_counts"] == {"CADENCE": limit, "PORT": 1}
        assert newcomer["review_selected"][name]
        effect = report["metrics"]["review_effect"][name]
        assert effect["CONFIRMED_C2"] == {"selected": 1, "gained": 1, "lost": 0}
        assert effect["CONFIRMED_BENIGN"] == {"selected": limit - 1, "gained": 0, "lost": 1}
    assert report["metrics"]["true_positive_episodes"] == 0
    assert report["metrics"]["false_positive_episodes"] == limit
    assert not report["operational_effectiveness_verified"] and report["model_calls"] == 0


def test_ground_truth_reversal_reports_lost_positive_and_new_false_promotion():
    data = competition(2)
    before = replay(data, 2)
    first, old, new = data["cases"][0]["episodes"]
    first.update(label="UNKNOWN", oracle="UNREVIEWED", control_group=None)
    old.update(label="CONFIRMED_C2", control_group=None)
    new.update(label="CONFIRMED_BENIGN", control_group="BULK_TRANSFER")
    after = replay(data, 2)
    assert before["cases"] == after["cases"]
    effect = after["metrics"]["review_effect"]["DIVERSE"]
    assert effect["CONFIRMED_C2"]["lost"] == 1
    assert effect["CONFIRMED_BENIGN"]["gained"] == 1
    assert effect["UNKNOWN"]["selected"] == 1
    assert effect["unassigned_selected"] == 0


@pytest.mark.parametrize("fault", ["score", "threshold", "allowlist", "indistinguishable"])
def test_no_replacement_across_a_score_or_policy_boundary(fault):
    data = competition(1, penalty=26 if fault in {"score", "threshold"} else 25)
    job = data["cases"][0]["job"]
    if fault == "threshold":
        job["analysis"]["minimum_candidate_score"] = 55
    elif fault == "allowlist":
        job["allowlist"] = [{"type": "IP", "value": "203.0.113.2", "description": "test"}]
    elif fault == "indistinguishable":
        for row in job["flow_records"][12:]:
            outbound = row["direction"] == "OUTBOUND"
            row["destination_port" if outbound else "source_port"] = 443
            row["total_bytes"] = 240 if outbound else 160
        data["cases"][0]["episodes"][-1]["service_port"] = 443
    report = replay(data, 1)
    comparison = report["cases"][0]["review_comparison"]
    assert comparison["eligible_c2"] == (1 if fault in {"threshold", "allowlist"} else 2)
    assert all(arm["selected"] == ["203.0.113.1"] for arm in comparison["arms"].values())


def test_unassigned_replacements_are_not_counted_as_benign_or_positive():
    data = competition(1)
    data["cases"][0]["episodes"].pop()
    report = replay(data, 1)
    effect = report["metrics"]["review_effect"]["DIVERSE"]
    assert effect["unassigned_selected"] == effect["unassigned_gained"] == 1
    assert effect["CONFIRMED_BENIGN"]["gained"] == effect["CONFIRMED_C2"]["gained"] == 0


def test_diversity_prefers_unrepresented_family_without_replacing_protected_peers():
    from c2hunter_analysis.domain import Candidate

    from c2hunter_controller.c2_evaluation_review import Priority, compare_review

    a, b, c, d = (f"192.0.2.{i}" for i in range(1, 5))
    priorities = {
        a: Priority(("CADENCE", "PORT"), (), False),
        b: Priority(("CADENCE",), (), True),
        c: Priority(("CADENCE", "PORT"), (), False),
        d: Priority(("CADENCE", "SHARED"), (), False),
    }
    pool = [Candidate(peer, 60, "HIGH", (), (), (), (), None, None) for peer in priorities]
    arms = compare_review(pool, priorities, 3, 2)["arms"]
    assert arms["RULE"]["selected"] == [a, b]
    assert arms["CONTEXT"]["selected"] == [a, c]
    assert arms["DIVERSE"]["selected"] == [a, d]
    assert arms["DIVERSE"]["displaced"] == [b]


@pytest.mark.parametrize("width", [256, 257])
def test_pool_limit_never_scores_a_partial_comparison(width):
    from c2hunter_analysis.domain import Candidate

    from c2hunter_controller.c2_evaluation_review import Priority, compare_review, review_effect

    peers = sorted(f"2001:db8::{i:x}" for i in range(1, width + 1))
    pool = [Candidate(p, 60, "HIGH", (), (), (), (), None, None) for p in peers]
    priorities = dict.fromkeys(peers, Priority(("CADENCE",), (), True))
    result = compare_review(pool, priorities, 5, 5)
    if width == 256:
        assert result["arms"]["RULE"]["selected"] == peers[:5]
    else:
        assert result["status"] == "POOL_LIMIT" and result["arms"] is None
        effect = review_effect([{"review_comparison": result}], [])
        assert effect["excluded_cases"] == 1 and effect["DIVERSE"] is None


def test_communication_status_slots_are_not_an_extra_review_budget():
    from c2hunter_analysis.domain import Candidate

    from c2hunter_controller.c2_evaluation_review import Priority, compare_review

    a, b = "192.0.2.1", "192.0.2.2"
    pool = [
        Candidate(a, 0, "LOW", (), (), (), (), None, None, "COMMUNICATION_STATUS"),
        Candidate(b, 0, "LOW", (), (), (), (), None, None),
    ]
    result = compare_review(pool, {b: Priority(("CADENCE",), (), True)}, 1, 5)
    assert all(arm["selected"] == [] for arm in result["arms"].values())


def test_human_report_separates_matcher_from_review_budget():
    from c2hunter_controller.c2_evaluation_cli import report_markdown

    data = competition(1)
    data["cases"][0]["episodes"][0]["oracle_reference"] = "private-review-note"
    text = report_markdown(replay(data, 1))
    assert "## Attribution changes" in text
    assert "## Fixed-budget review" in text
    assert "Candidate limit: 1; review limit: 1" in text
    assert "RULE: 0 C2, 1 benign" in text
    assert "Measured benign episodes: 1" in text
    assert "DIVERSE | 1 | 0 | 0 | 1" in text
    assert "private-review-note" not in text and "203.0.113." not in text


def test_excluded_same_peer_cannot_supply_control_coverage():
    from c2hunter_controller.c2_evaluation_cli import report_markdown
    from c2hunter_controller.c2_evaluation_review import review_effect

    report = replay(competition(1), 1)
    case = report["cases"][0]
    control, positive = report["miss_ledger"]
    excluded = {"case_id": "excluded", "review_comparison": {"status": "POOL_LIMIT", "arms": None}}
    control.update(case_id="excluded", review_selected=None)
    effect = review_effect([case, excluded], [control, positive])
    assert (effect["measured_cases"], effect["excluded_cases"]) == (1, 1)
    assert effect["RULE"]["unassigned_selected"] == 1
    assert effect["DIVERSE"]["unassigned_displaced"] == 1
    assert not effect["DIVERSE"]["controls"]
    report["metrics"]["review_effect"] = effect
    assert "No measured benign controls" in report_markdown(report)
