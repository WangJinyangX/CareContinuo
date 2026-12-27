from collections.abc import Callable
from pathlib import Path

import json

from app.contracts import Extraction, Fragment, Job

DATA = Path(__file__).with_name("data")


def reject_constant(value: str):
    raise ValueError(f"Invalid JSON number {value}")


def read_rows(path: Path) -> tuple[list[dict], str]:
    rows = []
    separator = ""
    with path.open(encoding="utf-8") as file:
        for index, line in enumerate(file, 1):
            try:
                row = json.loads(line, parse_constant=reject_constant)
            except ValueError as error:
                raise ValueError(f"{path.name}:{index}: {error}") from error
            if not isinstance(row, dict):
                raise ValueError(f"{path.name}:{index}: expected a JSON object")
            rows.append(row)
            if not line.endswith("\n"):
                separator = "\n"
    return rows, separator


def load_cases() -> list[dict]:
    cases = []
    for name, count in (("regression", 25), ("holdout", 8)):
        rows, _ = read_rows(DATA / f"{name}.jsonl")
        if len(rows) != count or any(row.get("split") != name for row in rows):
            raise ValueError(f"Expected {count} {name} cases in {name}.jsonl")
        cases.extend(rows)
    if len({case["id"] for case in cases}) != len(cases):
        raise ValueError("Duplicate evaluation case ID")
    for case in cases:
        sources = case["fragments"]
        for references in [*(item["evidence"] for item in case["items"]), *case["conflicts"]]:
            for segment, quote in references:
                if not 1 <= segment <= len(sources) or not quote or quote not in sources[segment - 1]:
                    raise ValueError(f"Invalid gold evidence in case {case['id']}")
    return cases


def make_job(case: dict) -> Job:
    return Job(jobId=case["jobId"], sourceVersion=1, fragments=[
        Fragment(id=i, versionId=i, pageNumber=None, lineNumber=i, excerpt=excerpt)
        for i, excerpt in enumerate(case["fragments"], start=1)
    ])


def align(expected: list, actual: list, matches: Callable) -> int:
    owners = {}

    def assign(target, seen):
        for index, item in enumerate(actual):
            if index in seen or not matches(target, item):
                continue
            seen.add(index)
            if index not in owners or assign(owners[index], seen):
                owners[index] = target
                return True
        return False

    return sum(assign(target, set()) for target in expected)


def score(case: dict, row: dict) -> dict:
    value = row.get("result")
    raw = row.get("raw")
    delivered = Extraction.model_validate(value) if value is not None else Extraction(candidates=[], conflicts=[])
    sources = make_job(case)
    excerpts = {item.id: item.excerpt for item in sources.fragments}

    def valid(ref):
        return bool(ref.quote.strip()) and ref.quote in excerpts.get(ref.segmentId, "")

    def cites(refs, segment, anchor):
        return any(ref.segmentId == segment and anchor in ref.quote for ref in refs)

    def identifies(expected, actual):
        return expected["kind"] == actual.kind and any(cites(actual.references, *e) for e in expected["evidence"])

    def correct_date(expected, actual):
        return expected["date"] == (actual.dueDate.isoformat() if actual.dueDate else None)

    def matches_conflict(expected, actual):
        return all(cites(actual.references, *reference) for reference in expected) and all(map(valid, actual.references))

    items, conflicts = case["items"], case["conflicts"]
    predictions, reports = delivered.candidates, delivered.conflicts
    matched = align(items, predictions, identifies)
    dated = align(items, predictions, lambda expected, actual: identifies(expected, actual) and correct_date(expected, actual))
    grounded = align(items, predictions, lambda expected, actual:
                     identifies(expected, actual) and all(map(valid, actual.references)))
    correct = align(items, predictions, lambda expected, actual:
                    identifies(expected, actual) and correct_date(expected, actual) and all(map(valid, actual.references)))
    conflicts_matched = align(conflicts, reports, matches_conflict)
    invalid_refs = sum(not valid(ref) for item in [*predictions, *reports] for ref in item.references)
    passed = bool(not row.get("error") and value is not None and correct == len(items) == len(predictions)
                  and conflicts_matched == len(conflicts) == len(reports) and not invalid_refs)
    issues = []
    if row.get("error"):
        issues.append(row["error"])
    if matched < len(items):
        issues.append("MISSED_ITEM")
    if matched < len(predictions):
        issues.append("EXTRA_OR_UNGROUNDED_ITEM")
    if dated < matched:
        issues.append("WRONG_DATE")
    if invalid_refs or grounded < matched:
        issues.append("WRONG_EVIDENCE")
    if conflicts_matched < len(conflicts):
        issues.append("MISSED_CONFLICT")
    if conflicts_matched < len(reports):
        issues.append("EXTRA_OR_UNGROUNDED_CONFLICT")
    if raw and raw["candidates"] and conflicts and not items:
        issues.append("RAW_CANDIDATE_ALONGSIDE_CONFLICT")
    return {"passed": passed, "criticalFailed": case["critical"] and not passed, "issues": issues,
            "expected": len(items), "predicted": len(predictions), "matched": matched, "correct": correct,
            "dated": dated, "grounded": grounded, "expectedConflicts": len(conflicts),
            "predictedConflicts": len(reports), "conflictsMatched": conflicts_matched}
