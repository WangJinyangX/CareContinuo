from datetime import date
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Fragment(StrictModel):
    id: int
    versionId: int
    pageNumber: int | None
    lineNumber: int
    excerpt: str


class Job(StrictModel):
    jobId: int
    sourceVersion: int
    fragments: list[Fragment] = Field(min_length=1, max_length=500)


class Reference(StrictModel):
    segmentId: int
    quote: str


class Candidate(StrictModel):
    kind: Literal["REVISIT", "PENDING_RESULT"]
    title: str
    instructions: str
    dueDate: date | None
    references: list[Reference]


class Conflict(StrictModel):
    reason: str
    references: list[Reference]


class Extraction(StrictModel):
    candidates: list[Candidate]
    conflicts: list[Conflict]


class Usage(StrictModel):
    inputTokens: int
    outputTokens: int
    cachedInputTokens: int | None = None
    cacheWriteTokens: int | None = None
    reasoningTokens: int | None = None


class Attempt(StrictModel):
    requestedModel: str
    returnedModel: str | None = None
    requestId: str | None = None
    elapsedMs: int
    usage: Usage | None = None


class Result(Extraction):
    model: str
    attempt: Attempt | None = None


class ModelFailure(HTTPException):
    def __init__(self, status: int, code: str, attempt: Attempt | None):
        super().__init__(status, code)
        self.attempt = attempt
