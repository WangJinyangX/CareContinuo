import asyncio
import json

import pytest
from httpx import ASGITransport, AsyncClient, Client, MockTransport, Response
from openai import OpenAI

from app.contracts import Job, ModelFailure
from app.extraction import GptExtraction, provider
from model_fixture import app


@pytest.mark.parametrize("malformed", [False, True])
def test_extraction_captures_usage_before_validating_output(malformed):
    excerpt = "安排 2099-12-05 门诊复诊"
    extraction = {
        "candidates": [{
            "kind": "REVISIT", "title": "门诊复诊", "instructions": excerpt,
            "dueDate": "2099-12-05", "references": [{"segmentId": 11, "quote": excerpt}],
        }],
        "conflicts": [],
    }

    def respond(request):
        assert "max_output_tokens" not in json.loads(request.content)
        return Response(200, headers={"x-request-id": "req_test"}, json={
            "model": "test-model", "status": "completed", "output": [{
                "type": "message", "id": "msg_test", "role": "assistant", "status": "completed", "content": [{
                    "type": "output_text", "text": "{" if malformed else json.dumps(extraction), "annotations": [],
                }],
            }], "usage": {"input_tokens": 30, "output_tokens": 12,
                          "input_tokens_details": {"cached_tokens": 5}, "output_tokens_details": {"reasoning_tokens": 4}},
        })

    job = Job.model_validate({"jobId": 1, "sourceVersion": 1, "fragments": [
        {"id": 11, "versionId": 2, "pageNumber": None, "lineNumber": 1, "excerpt": excerpt},
    ]})
    with OpenAI(api_key="test", http_client=Client(transport=MockTransport(respond))) as client:
        model = GptExtraction(client, "test-model")
        if malformed:
            with pytest.raises(ModelFailure) as failure:
                model.extract(job)
            assert failure.value.detail == "MODEL_INVALID_OUTPUT"
            attempt = failure.value.attempt
        else:
            result = model.extract(job)
            assert result.candidates[0].references[0].quote == excerpt
            attempt = result.attempt
    assert attempt.requestId == "req_test"
    assert (attempt.usage.inputTokens, attempt.usage.outputTokens, attempt.usage.cachedInputTokens,
            attempt.usage.reasoningTokens) == (30, 12, 5, 4)


@pytest.mark.parametrize(("marker", "status", "expected"), [
    ("", 200, "fixture"),
    ("[conflict]", 200, "fixture"),
    ("[empty]", 200, "fixture"),
    ("[wrong-date]", 422, "MODEL_DATE_MISMATCH"),
    ("[unsupported]", 422, "MODEL_SOURCE_MISMATCH"),
    ("[timeout]", 504, "MODEL_TIMEOUT"),
])
def test_source_validation_at_the_agent_boundary(marker, status, expected):
    async def extract():
        async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
            return await client.post("/internal/v1/followup-drafts", json={
                "jobId": 1, "sourceVersion": 1, "fragments": [
                    {"id": 11, "versionId": 2, "pageNumber": None, "lineNumber": 1,
                     "excerpt": f"{marker} 安排 2099-12-05 门诊复诊"},
                    {"id": 22, "versionId": 3, "pageNumber": 1, "lineNumber": 2,
                     "excerpt": "安排 2099-12-06 门诊复诊"},
                ],
            })

    response = asyncio.run(extract())
    assert response.status_code == status
    data = response.json()
    assert data["model" if status == 200 else "detail"] == expected
    if marker == "[conflict]":
        assert {reference["segmentId"] for reference in data["conflicts"][0]["references"]} == {11, 22}
    if marker == "[empty]":
        assert data["candidates"] == data["conflicts"] == []
    if marker in ("[wrong-date]", "[unsupported]"):
        assert data["attempt"]["usage"]["outputTokens"] == 20
    if marker == "[timeout]":
        assert data["attempt"]["usage"] is None


@pytest.mark.parametrize("status", [200, 429])
def test_request_closes_model_client_even_on_provider_error(tmp_path, monkeypatch, status):
    key = tmp_path / "key"
    key.write_text("fixture", encoding="utf-8")
    monkeypatch.setenv("CARE_OPENAI_KEY_PATH", str(key))
    monkeypatch.delenv("CARE_AGENT_KEY_FILE", raising=False)
    monkeypatch.delitem(app.dependency_overrides, provider)

    def respond(request):
        return Response(status, json={"model": "test-model", "status": "completed", "output": [{
            "type": "message", "id": "msg_test", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": '{"candidates":[],"conflicts":[]}', "annotations": []}],
        }]})

    transport = Client(transport=MockTransport(respond))
    monkeypatch.setattr("app.extraction.OpenAI", lambda **kwargs: OpenAI(http_client=transport, **kwargs))

    async def request():
        async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
            return await client.post("/internal/v1/followup-drafts", json={
                "jobId": 1, "sourceVersion": 1, "fragments": [
                    {"id": 11, "versionId": 2, "pageNumber": None, "lineNumber": 1, "excerpt": "合成空记录"},
                ],
            })

    response = asyncio.run(request())
    assert transport.is_closed
    if status == 200:
        assert response.status_code == 200 and response.json()["candidates"] == []
    else:
        assert response.status_code == 502
        assert response.json()["detail"] == "MODEL_QUOTA_OR_RATE_LIMIT"
