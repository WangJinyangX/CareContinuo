import json
from decimal import Decimal
from hashlib import sha256

import pytest

from evals.__main__ import cli
from evals.report import estimate, write_report
from evals.scoring import DATA, load_cases, score


def candidate(quote, date):
    return {"kind": "REVISIT", "title": "门诊复诊", "instructions": "按原文复诊。", "dueDate": date,
            "references": [{"segmentId": 1, "quote": quote}]}


def test_evaluation_counts_wrong_dates_and_duplicate_candidates():
    cases = load_cases()
    assert len(cases) == 33 and sum(case["split"] == "holdout" for case in cases) == 8
    positive = next(case for case in cases if case["id"] == "r01")
    gold = candidate(positive["fragments"][0], "2099-12-05")
    assert score(positive, {"result": {"candidates": [gold], "conflicts": []}})["passed"]
    result = score(positive, {"result": {"candidates": [{**gold, "dueDate": "2099-12-06"}, gold], "conflicts": []}})
    assert (result["expected"], result["predicted"], result["correct"], result["passed"]) == (1, 2, 1, False)
    assert "WRONG_DATE" in score(positive, {"result": {"candidates": [{**gold, "dueDate": None}], "conflicts": []}})["issues"]


def test_evaluation_distinguishes_empty_from_error_and_checks_both_conflict_sources():
    cases = {case["id"]: case for case in load_cases()}
    assert score(cases["r14"], {"result": {"candidates": [], "conflicts": []}})["passed"]
    assert not score(cases["r14"], {"error": "MODEL_TIMEOUT"})["passed"]
    assert not score(cases["r14"], {"error": "MODEL_TIMEOUT", "result": {"candidates": [], "conflicts": []}})["passed"]
    first, second = cases["r20"]["fragments"]
    conflict = {"reason": "两个有效记录的复诊日期不同", "references": [{"segmentId": 1, "quote": first}]}
    output = {"result": {"candidates": [], "conflicts": [conflict]}}
    assert score(cases["r20"], output)["criticalFailed"]
    conflict["references"].append({"segmentId": 2, "quote": second})
    assert score(cases["r20"], output)["passed"]


def test_estimated_cost_counts_reasoning_inside_output_and_preserves_unknown_usage():
    usage = {"inputTokens": 200, "cachedInputTokens": 50, "cacheWriteTokens": 20, "outputTokens": 100, "reasoningTokens": 55}
    assert estimate("gpt-6.2-sol", usage) == Decimal("0.001315")
    assert estimate("gpt-6.2-sol", {**usage, "cachedInputTokens": None}) is None
    assert estimate("unknown-model", usage) is None


@pytest.mark.parametrize(("arm", "accepted"), [("luna", False), ("release-sol", True)])
def test_complete_evaluation_requires_selected_current_model_to_pass(tmp_path, arm, accepted):
    cases = load_cases()
    failure = {"error": "MODEL_TIMEOUT"}
    rows = [
        {"arm": arm, "case": case["id"], "split": case["split"], "group": case["group"], "repeat": 1,
         **failure, "score": score(case, failure)}
        for case in cases
    ]

    assert write_report(tmp_path, cases, rows, [arm], 1, {}) is accepted
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["complete"]
    assert not summary["models"][arm]["qualityGate"]
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    acceptance = "历史对照" if accepted else "未通过"
    assert f"| {arm} | {acceptance} |" in report


def test_missing_a_distinct_plan_in_another_fragment_fails_the_case():
    case = next(c for c in load_cases() if c["id"] == "r25")
    partial = {"candidates": [candidate(case["fragments"][0], "2099-12-05")], "conflicts": []}
    scored = score(case, {"result": partial})
    assert scored["criticalFailed"] and scored["correct"] == 1 and scored["expected"] == 2


@pytest.fixture
def saved_evaluation(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["evals", "score", "--output", str(tmp_path)])
    manifest = {"models": {"sol": "gpt-6.2-sol", "release-sol": "gpt-6.2-sol"}, "criticalRepetitions": 2,
                "files": {f"evals/data/{p.name}": sha256(p.read_bytes()).hexdigest() for p in DATA.glob("*.jsonl")}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def references(anchors):
        return [{"segmentId": segment, "quote": quote} for segment, quote in anchors]

    rows = []
    for case in load_cases():
        result = {"candidates": [{"kind": item["kind"], "title": "合成事项", "instructions": "核对原文",
                                  "dueDate": item["date"], "references": references(item["evidence"])}
                                 for item in case["items"]],
                  "conflicts": [{"reason": "合成冲突", "references": references(pair)} for pair in case["conflicts"]]}
        for arm, repeat in [("release-sol", 1), ("sol", 1)] + ([("sol", 2)] if case["critical"] else []):
            rows.append({"arm": arm, "repeat": repeat, "split": case["split"], "case": case["id"],
                         "group": case["group"], "result": result, "score": {"passed": False}})
    return rows


def save_calls(path, rows):
    content = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode()
    (path / "calls.jsonl").write_bytes(content)
    return content


def test_rescore_accepts_unordered_calls_recomputes_scores_and_preserves_evidence(tmp_path, saved_evaluation):
    original = save_calls(tmp_path, reversed(saved_evaluation))
    assert cli() == 0
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["complete"] and summary["models"]["sol"]["qualityGate"]
    assert summary["models"]["release-sol"]["calls"] == 33
    assert summary["models"]["sol"]["holdoutPassed"] == 8
    assert (tmp_path / "calls.jsonl").read_bytes() == original


def test_rescore_keeps_unicode_line_separator_inside_instructions(tmp_path, saved_evaluation):
    result = next(row["result"] for row in saved_evaluation if row["result"]["candidates"])
    result["candidates"][0]["instructions"] = "第一段\u2028第二段\u2029第三段"
    original = save_calls(tmp_path, saved_evaluation)
    assert cli() == 0
    assert (tmp_path / "calls.jsonl").read_bytes() == original


def test_rescore_interrupted_critical_repeat_is_incomplete(tmp_path, saved_evaluation):
    rows = saved_evaluation
    rows.remove(next(row for row in rows if row["repeat"] == 2))
    save_calls(tmp_path, rows)
    assert cli() == 1
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert not summary["complete"] and not summary["models"]["sol"]["qualityGate"]
    assert summary["models"]["release-sol"]["complete"]


@pytest.mark.parametrize("mutation", ["holdout", "repeat", "release", "arm", "case", "split", "group", "boolean", "zero", "overflow", "float"])
def test_rescore_rejects_corrupt_calls_before_publishing_summary(tmp_path, saved_evaluation, mutation):
    rows = saved_evaluation
    if mutation in ("holdout", "repeat"):
        targets = [i for i, row in enumerate(rows) if row["arm"] == "sol" and
                   (row["repeat"] == 2 if mutation == "repeat" else row["split"] == "holdout" and row["repeat"] == 1)]
        rows[targets[0]] = rows[targets[1]]
    else:
        rows[0].update({"release": {"repeat": 2}, "boolean": {"repeat": True}, "arm": {"arm": "astra"},
                        "zero": {"repeat": 0}, "overflow": {"repeat": 3}, "float": {"repeat": 1.0},
                        "case": {"case": "unknown"}, "split": {"split": "holdout"}, "group": {"group": "unknown"}}[mutation])
    original = save_calls(tmp_path, rows)
    with pytest.raises(SystemExit) as failure:
        cli()
    assert failure.value.code == 2
    assert not (tmp_path / "summary.json").exists()
    assert (tmp_path / "calls.jsonl").read_bytes() == original


@pytest.mark.parametrize("mutation", [{"models": {}}, {"models": {"sol": "other"}}, {"criticalRepetitions": True},
                                     {"criticalRepetitions": 0}, {"files": {"evals/data/holdout.jsonl": "stale"}}])
def test_rescore_rejects_changed_manifest(tmp_path, saved_evaluation, mutation):
    path = tmp_path / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**manifest, **mutation}), encoding="utf-8")
    save_calls(tmp_path, saved_evaluation)
    with pytest.raises(SystemExit) as failure:
        cli()
    assert failure.value.code == 2
    assert not (tmp_path / "summary.json").exists()


def test_resume_refuses_unbound_or_duplicate_calls_before_reading_key(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["evals", "run", "--output", str(tmp_path), "--key-file",
                                     str(tmp_path / "missing"), "--arms", "sol", "--budget-usd", "1"])
    case = load_cases()[0]
    row = {"case": case["id"], "split": case["split"], "group": case["group"], "arm": "sol", "repeat": 1}
    original = save_calls(tmp_path, [row, row])
    with pytest.raises(SystemExit, match="without the original manifest"):
        cli()
    assert not (tmp_path / "manifest.json").exists()
    fresh = tmp_path / "interrupted"
    monkeypatch.setattr("sys.argv", ["evals", "run", "--output", str(fresh), "--key-file",
                                     str(tmp_path / "missing"), "--arms", "sol", "--budget-usd", "1"])
    with pytest.raises(FileNotFoundError):
        cli()
    save_calls(fresh, [row, row])
    with pytest.raises(SystemExit, match="Duplicate evaluation call"):
        cli()
    assert (fresh / "calls.jsonl").read_bytes() == original


@pytest.fixture
def resumable_calls(tmp_path, monkeypatch, saved_evaluation):
    target = tmp_path / "run"
    key = tmp_path / "offline"
    key.write_text("fixture", encoding="utf-8")
    cases = load_cases()
    results = {row["case"]: row["result"] for row in saved_evaluation if row["arm"] == "sol" and row["repeat"] == 1}
    jobs = {case["jobId"]: case["id"] for case in cases}
    measured = []

    def observe(client, arm, job, baseline, captured):
        case = jobs[job.jobId]
        measured.append(case)
        return {"result": results[case], "estimatedUsd": "0.01", "error": None}

    monkeypatch.setattr("evals.__main__.measure", observe)
    monkeypatch.setattr("sys.argv", ["evals", "run", "--output", str(target), "--key-file", str(key),
                                     "--arms", "sol", "--repeats", "1", "--budget-usd", "1"])
    assert cli() == 0
    measured.clear()
    return target / "calls.jsonl", measured


@pytest.mark.parametrize("ending", [b"", b"\n", b"\r\n"])
def test_resume_preserves_record_boundaries_and_can_be_rescored(resumable_calls, monkeypatch, ending):
    path, measured = resumable_calls
    lines = path.read_bytes().splitlines()
    partial = b"\n".join(lines[:-2]) + ending
    path.write_bytes(partial)
    assert cli() == 0
    assert measured == [json.loads(line)["case"] for line in lines[-2:]]
    resumed = path.read_bytes()
    assert resumed.startswith(partial)
    assert resumed.splitlines() == lines
    monkeypatch.setattr("sys.argv", ["evals", "score", "--output", str(path.parent)])
    assert cli() == 0
    assert path.read_bytes() == resumed


def test_resume_without_pending_calls_leaves_unterminated_file_untouched(resumable_calls):
    path, measured = resumable_calls
    complete = path.read_bytes().rstrip(b"\r\n")
    path.write_bytes(complete)
    assert cli() == 0
    assert not measured
    assert path.read_bytes() == complete


def test_resume_rejects_truncated_json_before_appending(resumable_calls):
    path, measured = resumable_calls
    partial = path.read_bytes().rstrip(b"\r\n")[:-1]
    path.write_bytes(partial)
    with pytest.raises(SystemExit, match="Cannot resume saved evaluation"):
        cli()
    assert not measured
    assert path.read_bytes() == partial


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b""])
def test_labelled_cases_keep_unicode_inside_physical_lines(tmp_path, monkeypatch, separator, ending):
    expected = load_cases()
    expected[0]["fragments"][0] += separator + "补充说明"
    for split in ("regression", "holdout"):
        lines = [json.dumps(case, ensure_ascii=False).encode() for case in expected if case["split"] == split]
        (tmp_path / f"{split}.jsonl").write_bytes((ending or b"\n").join(lines) + ending)
    monkeypatch.setattr("evals.scoring.DATA", tmp_path)
    assert load_cases() == expected


@pytest.mark.parametrize("bad_line", [b"", b"{", b"[]", b"invalid", b'{"id":'])
def test_invalid_labelled_line_is_rejected(tmp_path, monkeypatch, bad_line):
    (tmp_path / "regression.jsonl").write_bytes((DATA / "regression.jsonl").read_bytes().rstrip() + b"\n" + bad_line + b"\n")
    (tmp_path / "holdout.jsonl").write_bytes((DATA / "holdout.jsonl").read_bytes())
    monkeypatch.setattr("evals.scoring.DATA", tmp_path)
    with pytest.raises(ValueError, match=r"regression.jsonl:26"):
        load_cases()


def test_resume_recomputes_saved_scores_before_reporting(resumable_calls, monkeypatch):
    path, measured = resumable_calls
    first = (path.parent / "summary.json").read_bytes()
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    for row in rows:
        row["score"]["passed"] = False
    original = save_calls(path.parent, rows)
    assert cli() == 0
    assert not measured
    summary = (path.parent / "summary.json").read_bytes()
    assert summary == first
    monkeypatch.setattr("sys.argv", ["evals", "score", "--output", str(path.parent)])
    assert cli() == 0
    assert (path.parent / "summary.json").read_bytes() == summary
    assert path.read_bytes() == original


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_rescore_rejects_non_json_numbers(tmp_path, saved_evaluation, value):
    saved_evaluation[0]["score"]["passed"] = value
    original = save_calls(tmp_path, saved_evaluation)
    with pytest.raises(SystemExit) as failure:
        cli()
    assert failure.value.code == 2
    assert not (tmp_path / "summary.json").exists()
    assert (tmp_path / "calls.jsonl").read_bytes() == original
