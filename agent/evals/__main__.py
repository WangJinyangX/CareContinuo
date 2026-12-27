import argparse
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import monotonic
from types import ModuleType

from fastapi import HTTPException
from httpx import Client
from openai import OpenAI

from app import contracts, evidence, extraction
from evals.report import RATE_SNAPSHOT, estimate, evaluation_plan, validate_rows, write_report
from evals.scoring import DATA, load_cases, make_job, read_rows, score

MODELS = {"release-sol": "gpt-6.2-sol", "sol": "gpt-6.2-sol", "astra": "gpt-6.2-astra", "luna": "gpt-6-luna"}
UNAVAILABLE = {"MODEL_AUTHENTICATION_FAILED", "MODEL_PERMISSION_DENIED", "MODEL_UNAVAILABLE", "MODEL_QUOTA_OR_RATE_LIMIT"}
BASELINE = "v0.1.5"


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=Path(__file__).resolve().parents[2])


def baseline_module(source: bytes):
    module = ModuleType("carecontinuo_release_extraction")
    sys.modules[module.__name__] = module
    exec(compile(source.decode("utf-8"), f"{BASELINE}:agent/app/extraction.py", "exec"), module.__dict__)
    return module


def extraction_output(result) -> dict:
    return result.model_dump(mode="json", include={"candidates", "conflicts"})


def measure(client, arm, job, baseline, captured):
    result = raw = error = attempt = None
    captured.clear()
    start = monotonic()
    try:
        if arm == "release-sol":
            result = baseline.generate(baseline.Job.model_validate(job.model_dump()), baseline.GptExtraction(client, MODELS[arm]))
            raw = extraction_output(result)
        else:
            value = extraction.GptExtraction(client, MODELS[arm]).extract(job)
            raw = extraction_output(value)
            attempt = value.attempt
            result = evidence.validate_result(job, value)
    except HTTPException as failure:
        error = failure.detail
        if isinstance(failure, contracts.ModelFailure):
            attempt = failure.attempt
    if arm == "release-sol":
        payload = captured.get("payload", {})
        attempt = contracts.Attempt(requestedModel=MODELS[arm], returnedModel=payload.get("model"),
                                     requestId=captured.get("requestId"), elapsedMs=round((monotonic() - start) * 1000),
                                     usage=extraction.read_usage(payload))
        if raw is None:
            for item in payload.get("output", []):
                for content in item.get("content", []):
                    if content.get("type") == "output_text":
                        try:
                            raw = contracts.Extraction.model_validate_json(content["text"]).model_dump(mode="json")
                        except ValueError:
                            pass
    observed = attempt.model_dump(mode="json") if attempt else None
    cost = estimate(observed["returnedModel"], observed["usage"]) if observed else None
    return {"raw": raw, "result": extraction_output(result) if result else None, "error": error,
            "attempt": observed, "estimatedUsd": str(cost) if cost is not None else None}


def saved_calls(path, plan):
    rows, separator = read_rows(path)
    completed = validate_rows(plan, rows)
    for row in rows:
        case = plan[row["arm"], row["case"], row["repeat"]]
        row["score"] = score(case, row)
    return rows, separator, completed


def run(args, cases):
    target = args.output.resolve()
    target.mkdir(parents=True, exist_ok=True)
    data_path, metadata_path = target / "calls.jsonl", target / "manifest.json"
    source = git("show", f"{BASELINE}:agent/app/extraction.py") if "release-sol" in args.arms else None
    root = DATA.parents[1]
    hashed = [*sorted(DATA.glob("*.jsonl")), *sorted((root / "app").glob("*.py")), root / "uv.lock", Path(__file__),
              Path(__file__).with_name("report.py"), Path(__file__).with_name("rates.json"), Path(__file__).with_name("scoring.py")]
    manifest = {"baseCommit": git("rev-parse", "HEAD").decode().strip(), "files": {
        str(path.relative_to(root).as_posix()): sha256(path.read_bytes()).hexdigest() for path in hashed},
        "models": {arm: MODELS[arm] for arm in args.arms}, "criticalRepetitions": args.repeats,
        "budgetUsd": str(args.budget_usd), "reasoning": "low", "priceDate": RATE_SNAPSHOT["asOf"],
        "priceSource": RATE_SNAPSHOT["source"], "baselineCommit": git("rev-parse", BASELINE).decode().strip() if source else None,
        "baselineExtractionSha256": sha256(source).hexdigest() if source else None}
    if metadata_path.exists():
        if json.loads(metadata_path.read_text(encoding="utf-8")) != manifest:
            raise SystemExit("Run inputs changed. Use a new output directory to keep evidence comparable.")
    elif data_path.exists():
        raise SystemExit("Cannot resume calls without the original manifest.")
    else:
        metadata_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    plan = evaluation_plan(cases, args.arms, args.repeats)
    try:
        rows, separator, completed = saved_calls(data_path, plan) if data_path.exists() else ([], "", set())
    except ValueError as error:
        raise SystemExit(f"Cannot resume saved evaluation: {error}") from error
    spent = sum((Decimal(row["estimatedUsd"]) for row in rows if row["estimatedUsd"] is not None), Decimal(0))
    captured = {}

    def observe(response):
        response.read()
        captured["requestId"] = response.headers.get("x-request-id")
        if response.is_success:
            captured["payload"] = response.json()

    key = args.key_file.read_text(encoding="utf-8").strip()
    if not key:
        raise SystemExit("Model key file is empty.")
    baseline = baseline_module(source) if source else None
    try:
        with (OpenAI(api_key=key, timeout=45.0, max_retries=0,
                     http_client=Client(event_hooks={"response": [observe]})) as client,
              data_path.open("a", encoding="utf-8") as file):
            unavailable = {row["arm"] for row in rows if row.get("error") in UNAVAILABLE}
            for (arm, case_id, repeat), case in plan.items():
                if arm in unavailable or (arm, case_id, repeat) in completed:
                    continue
                if spent >= args.budget_usd:
                    print("已达到累计估算预算，停止发起新请求。", flush=True)
                    return False
                observation = measure(client, arm, make_job(case), baseline, captured)
                row = {"arm": arm, "case": case_id, "split": case["split"], "group": case["group"],
                       "repeat": repeat, **observation}
                row["score"] = score(case, row)
                file.write(separator + json.dumps(row, ensure_ascii=False) + "\n")
                separator = ""
                file.flush()
                rows.append(row)
                if row["estimatedUsd"] is not None:
                    spent += Decimal(row["estimatedUsd"])
                if row["error"] in UNAVAILABLE:
                    unavailable.add(arm)
                print(f"{arm} {case_id} #{repeat}: {row['error'] or row['score']['passed']} 估算累计 ${spent:.5f}", flush=True)
    finally:
        passed = write_report(target, cases, rows, args.arms, args.repeats, manifest)
    return passed


def rescore(target, cases):
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError("Invalid evaluation manifest")
    models, repeats = manifest["models"], manifest["criticalRepetitions"]
    if (not isinstance(models, dict) or not models or type(repeats) is not int or repeats not in (1, 2, 3)
            or any(arm not in MODELS or MODELS[arm] != model for arm, model in models.items())):
        raise ValueError("Invalid evaluation models or repetition count")
    expected = {f"evals/data/{path.name}": sha256(path.read_bytes()).hexdigest() for path in DATA.glob("*.jsonl")}
    if expected != {key: value for key, value in manifest["files"].items() if key.startswith("evals/data/")}:
        raise ValueError("Saved evaluation used a different labelled dataset")
    arms = list(models)
    rows, _, _ = saved_calls(target / "calls.jsonl", evaluation_plan(cases, arms, repeats))
    return write_report(target, cases, rows, arms, repeats, manifest)


def cli():
    parser = argparse.ArgumentParser(description="CareContinuo 合成 Agent 评测")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="离线校验固定标注集")
    live = commands.add_parser("run", help="运行付费模型对照")
    live.add_argument("--key-file", type=Path, required=True)
    live.add_argument("--output", type=Path, required=True)
    live.add_argument("--budget-usd", type=Decimal, required=True)
    live.add_argument("--arms", choices=MODELS, nargs="+", default=list(MODELS))
    live.add_argument("--repeats", type=int, choices=(1, 2, 3), default=3)
    saved = commands.add_parser("score", help="重新评分已保存的合成响应")
    saved.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        cases = load_cases()
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(f"Invalid evaluation dataset: {error}")
    if args.command == "check":
        print(f"合成标注 {len(cases)} 条，其中留出 {sum(case['split'] == 'holdout' for case in cases)} 条")
        return 0
    if args.command == "score":
        try:
            return 0 if rescore(args.output, cases) else 1
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.error(f"Invalid saved evaluation: {error}")
    if not args.budget_usd.is_finite() or not 0 < args.budget_usd <= Decimal(10):
        parser.error("--budget-usd 必须在 (0, 10] 美元范围内")
    if len(set(args.arms)) != len(args.arms):
        parser.error("--arms 不能重复")
    return 0 if run(args, cases) else 1


if __name__ == "__main__":
    raise SystemExit(cli())
