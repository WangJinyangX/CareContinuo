from decimal import Decimal
from hashlib import sha256
from io import StringIO
import json

import pytest

from evals.blind import collect, load_packet


def packet(case=None):
    raw = json.dumps({"synthetic": True, "cases": [case or {"id": "S-01", "fragments": ["合成的旧记录。"]}]}, ensure_ascii=False).encode()
    return raw, sha256(raw).hexdigest()


def test_accepts_only_precommitted_unlabelled_synthetic_input():
    raw, digest = packet()
    assert load_packet(raw, digest)[0]["id"] == "S-01"
    with pytest.raises(ValueError, match="digest"):
        load_packet(raw + b" ", digest)
    with pytest.raises(ValueError, match="only opaque"):
        load_packet(*packet({"id": "S-01", "fragments": ["合成的旧记录。"], "expected": "answer"}))
    raw = b'{"synthetic":false,"cases":[]}'
    with pytest.raises(ValueError, match="synthetic-only"):
        load_packet(raw, sha256(raw).hexdigest())


def test_review_packet_omits_model_identity_raw_output_and_usage():
    ledger, blind = StringIO(), StringIO()
    result = {"candidates": [], "conflicts": []}
    seen = []
    def observe(job):
        seen.append(job.fragments[0].excerpt)
        return {"result": result, "raw": result, "error": None, "attempt": {"returnedModel": "fixture"}, "estimatedUsd": "0.01"}
    collect(load_packet(*packet()), observe, ledger, blind, Decimal("1"))
    assert seen == ["合成的旧记录。"]
    assert json.loads(ledger.getvalue())["attempt"]["returnedModel"] == "fixture"
    assert json.loads(blind.getvalue()) == {"id": "S-01", "fragments": seen, "result": result, "error": None}


def test_auth_failure_is_ledgered_and_stops_remaining_calls():
    ledger, blind = StringIO(), StringIO()
    row = {"result": None, "raw": None, "error": "MODEL_PERMISSION_DENIED", "attempt": None, "estimatedUsd": None}
    with pytest.raises(RuntimeError, match="partial"):
        collect(load_packet(*packet()) * 2, lambda job: row, ledger, blind, Decimal("1"))
    assert len(ledger.getvalue().splitlines()) == len(blind.getvalue().splitlines()) == 1
