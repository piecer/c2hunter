"""Selective detail history must retain the backend's original list semantics."""

import sys
from contextlib import closing

import psycopg
import pytest
from psycopg.pq import TransactionStatus

from tests import test_candidate_workflow_postgres as postgres

database = postgres.database
stored = postgres.stored


@pytest.mark.parametrize("resource", ["decision", "action", "ti_lookup", "misp_action"])
def test_postgres_detail_only_fetches_matching_history(stored, monkeypatch, resource):
    repository, _, _, _ = stored
    save = getattr(repository, f"save_candidate_{resource}")
    history = getattr(repository, f"list_candidate_{resource}s")
    for identity, owner in [("z", "chosen"), ("b", "other"), ("a", "chosen")]:
        save({"id": identity, "candidate_id": owner, "created_at": "tied"})

    returned = []
    execute = postgres.ObservedCursor.execute

    def observe(cursor, *args):
        result = execute(cursor, *args)
        returned.append(cursor.native.rowcount)
        return result

    monkeypatch.setattr(postgres.ObservedCursor, "execute", observe)
    assert [row["id"] for row in history("chosen")] == ["a", "z"]
    assert history("absent") == []
    assert [row["id"] for row in history(None)] == ["a", "b", "z"]
    assert returned == [2, 0, 3]


def test_postgres_detail_keeps_python_equality_and_legacy_json(stored):
    repository, connection, control, _ = stored
    history = repository.list_candidate_actions
    for identity, owner in [("a", 1), ("b", "1"), ("c", True), ("d", None), ("e", [])]:
        repository.save_candidate_action({"id": identity, "candidate_id": owner})
    control.execute(
        "INSERT INTO controller_objects VALUES ('candidate-action','f',to_jsonb(%s::text))",
        ('{"id":"f","candidate_id":"1"}',),
    )
    assert [row["id"] for row in history("1")] == ["b", "f"]
    assert [row["id"] for row in history(1)] == ["a", "c"]
    assert history("true") == history("[]") == history("\x00") == history("\ud800") == []

    control.execute("INSERT INTO controller_objects VALUES ('candidate-action','g','{}')")
    assert history()[-1] == {}
    connection.finishes.clear()
    with pytest.raises(KeyError, match="candidate_id"):
        history("absent")
    assert connection.finishes == ["commit"]


@pytest.mark.parametrize("depth", [1, 65])
def test_postgres_detail_keeps_off_target_decode_error_before_missing_key(stored, depth):
    repository, connection, control, _ = stored
    limit = sys.get_int_max_str_digits()
    if not 0 < limit < 131072:
        pytest.skip("Python accepts all PostgreSQL integer lengths")
    # JSONB expands an exponent to a bare integer which the driver cannot decode.
    nested = "[" * depth + f"-1e{limit}" + "]" * depth
    control.execute(
        "INSERT INTO controller_objects VALUES ('candidate-action','a','{}'),"
        "('candidate-action','b',%s::jsonb)",
        ('{"candidate_id":"other","nested":' + nested + "}",),
    )
    with pytest.raises(ValueError, match="integer string conversion"):
        repository.list_candidate_actions("absent")
    assert connection.finishes == ["rollback"]


@pytest.mark.parametrize("resource", ["decision", "action", "ti_lookup", "misp_action"])
def test_detail_preserves_client_encoding_error_in_borrowed_transaction(stored, resource):
    repository, connection, _, _ = stored
    record = {"id": "a", "candidate_id": "other", "note": "한"}
    getattr(repository, f"save_candidate_{resource}")(record)
    history = getattr(repository, f"list_candidate_{resource}s")
    kind = "candidate-" + resource.replace("_", "-")
    for read in (lambda: repository._list(kind), lambda: history("absent")):
        connection.finishes.clear()
        connection.execute("SET LOCAL client_encoding = 'LATIN1'")
        try:
            with pytest.raises(psycopg.errors.UntranslatableCharacter):
                read()
            assert connection.info.transaction_status == TransactionStatus.INERROR
            assert connection.finishes == []
        finally:
            connection.rollback()
    assert history("absent") == []
    assert history("other") == [record]


def test_postgres_detail_respects_rebound_list_owner(stored, monkeypatch):
    repository, connection, _, dsn = stored
    connection.execute("SELECT 1")  # Open a caller-owned transaction.
    pending = repository.save_candidate_action({"id": "pending", "candidate_id": "chosen"})
    assert repository.list_candidate_actions("chosen") == [pending]
    with closing(postgres.lifecycle.repository(dsn)) as reader, monkeypatch.context() as patch:
        patch.setattr(repository, "_list", reader._list)
        assert repository.list_candidate_actions("chosen") == []
    assert connection.finishes == []
    connection.rollback()
