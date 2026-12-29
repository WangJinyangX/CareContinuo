from datetime import date
from time import sleep

from app.contracts import Attempt, Candidate, Conflict, Job, ModelFailure, Reference, Result, Usage
from app.extraction import provider
from app.main import app


class TestModel:
    def extract(self, job: Job) -> Result:
        first = job.fragments[0]
        evidence = Reference(segmentId=first.id, quote=first.excerpt.removeprefix("[quoted] "))
        attempt = Attempt(requestedModel="fixture", returnedModel="fixture", requestId=f"fixture-{job.jobId}", elapsedMs=12,
                          usage=Usage(inputTokens=80, outputTokens=20, cachedInputTokens=0, reasoningTokens=4))
        if "[repeat]" in first.excerpt:
            evidence = Reference(segmentId=first.id, quote="安排 2099-12-05 门诊复诊")
        if "[timeout]" in first.excerpt:
            raise ModelFailure(504, "MODEL_TIMEOUT", attempt.model_copy(update={"usage": None}))
        if "[delayed]" in first.excerpt:
            sleep(4)
        if "[conflict]" in first.excerpt:
            second = job.fragments[1]
            return Result(model="fixture", attempt=attempt, candidates=[], conflicts=[Conflict(
                reason="同一随访的复诊日期不一致",
                references=[evidence, Reference(segmentId=second.id, quote=second.excerpt)],
            )])
        if "[unsupported]" in first.excerpt:
            evidence = Reference(segmentId=first.id, quote="原文并不存在的句子")
        if "[empty]" in first.excerpt:
            return Result(model="fixture", attempt=attempt, conflicts=[], candidates=[])
        due = date(2099, 12, 6) if "[wrong-date]" in first.excerpt else date(2099, 12, 5)
        return Result(model="fixture", attempt=attempt, conflicts=[], candidates=[Candidate(
            kind="REVISIT", title="合成门诊复诊", instructions="请按原文所列安排复诊。",
            dueDate=due, references=([evidence, Reference(segmentId=job.fragments[1].id, quote=evidence.quote)]
                                     if "[repeat]" in first.excerpt and len(job.fragments) == 2 else [evidence]),
        )])


app.dependency_overrides[provider] = TestModel
