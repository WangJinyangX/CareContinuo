"""Validate model output against supplied fragments before handing it to clinical review."""
import re

from app.contracts import Candidate, Job, ModelFailure, Result


EXPLICIT_DATE = re.compile(
    r"(?<![\d-])(\d{4})\s*(?:[-/.]\s*(\d{1,2})\s*[-/.]\s*(\d{1,2})(?!\d)|年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日)"
)


def supports_date(candidate: Candidate) -> bool:
    if candidate.dueDate is None:
        return True
    expected = (candidate.dueDate.year, candidate.dueDate.month, candidate.dueDate.day)
    return any(
        (int(year), int(month or chinese_month), int(day or chinese_day)) == expected
        for ref in candidate.references
        for year, month, day, chinese_month, chinese_day in EXPLICIT_DATE.findall(ref.quote)
    )


def validate_result(job: Job, result: Result) -> Result:
    source = {item.id: item.excerpt for item in job.fragments}
    for item in result.conflicts or result.candidates:
        if not item.references or any(not ref.quote.strip() or ref.quote not in source.get(ref.segmentId, "")
                                      for ref in item.references):
            raise ModelFailure(422, "MODEL_SOURCE_MISMATCH", result.attempt)
    if any(len({ref.segmentId for ref in item.references}) < 2 for item in result.conflicts):
        raise ModelFailure(422, "MODEL_SOURCE_MISMATCH", result.attempt)
    if result.conflicts:
        return result.model_copy(update={"candidates": []})
    if any(not supports_date(candidate) for candidate in result.candidates):
        raise ModelFailure(422, "MODEL_DATE_MISMATCH", result.attempt)
    return result
