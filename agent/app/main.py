from hmac import compare_digest
from os import getenv
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse

from app.contracts import ModelFailure, Result
from app.extraction import generate

app = FastAPI(title="CareContinuo Agent", docs_url=None, redoc_url=None, openapi_url=None)
def validate_caller(authorization: str = Header(default="")) -> None:
    path = getenv("CARE_AGENT_KEY_FILE")
    if path is None:
        return
    key = Path(path).read_text(encoding="utf-8").strip()
    if len(key) < 32:
        raise RuntimeError("Invalid Agent service key")
    if not compare_digest(authorization.encode("utf-8"), ("Bearer " + key).encode("utf-8")):
        raise HTTPException(status_code=401, detail="INTERNAL_AUTH_REQUIRED")


app.post("/internal/v1/followup-drafts", response_model=Result, dependencies=[Depends(validate_caller)])(generate)


@app.exception_handler(ModelFailure)
async def model_failure(_request, failure: ModelFailure) -> JSONResponse:
    attempt = failure.attempt.model_dump(mode="json") if failure.attempt else None
    return JSONResponse({"detail": failure.detail, "attempt": attempt}, status_code=failure.status_code)


@app.get("/health")
def health() -> dict[str, str]:
    return {"service": "carecontinuo-agent", "status": "ready"}
