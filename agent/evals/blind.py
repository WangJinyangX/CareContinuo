"""Collect model answers for an independently sealed, synthetic-only semantic review.

The reviewer keeps the rubric and answer key outside the input file. This program
collects evidence; it does not grade answers or authorize any clinical action.
"""
import argparse
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path

from openai import OpenAI

from evals.__main__ import MODELS, UNAVAILABLE, measure
from evals.scoring import make_job


def load_packet(raw: bytes, digest: str):
    if sha256(raw).hexdigest() != digest.lower():
        raise ValueError("Synthetic input packet differs from the reviewer-sealed digest")
    packet = json.loads(raw.decode("utf-8"))
    if not isinstance(packet, dict) or set(packet) != {"synthetic", "cases"} or packet["synthetic"] is not True:
        raise ValueError("Expected a synthetic-only packet with no rubric or answers")
    cases = packet["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= 50:
        raise ValueError("Expected 1-50 synthetic cases")
    ids = set()
    for case in cases:
        if not isinstance(case, dict) or set(case) != {"id", "fragments"}:
            raise ValueError("Cases may contain only opaque IDs and synthetic source fragments")
        key, fragments = case["id"], case["fragments"]
        if not isinstance(key, str) or not 1 <= len(key) <= 80 or key in ids:
            raise ValueError("Case IDs must be unique, nonempty strings")
        if (not isinstance(fragments, list) or not 1 <= len(fragments) <= 12
                or not all(isinstance(value, str) and 1 <= len(value.strip()) <= 4000 for value in fragments)):
            raise ValueError("Invalid synthetic source fragments")
        ids.add(key)
    return cases


def collect(cases, observe, ledger, blind, budget):
    spent = Decimal(0)
    for index, case in enumerate(cases, 1):
        if spent >= budget:
            raise RuntimeError("Configured evaluation budget reached; partial ledger retained")
        job = make_job({"jobId": index, "fragments": case["fragments"]})
        row = observe(job)
        if row["estimatedUsd"] is not None:
            spent += Decimal(row["estimatedUsd"])
        ledger.write(json.dumps({"id": case["id"], **row}, ensure_ascii=False) + "\n")
        ledger.flush()
        blind.write(json.dumps({"id": case["id"], "fragments": case["fragments"], "result": row["result"],
                                "error": row["error"]}, ensure_ascii=False) + "\n")
        blind.flush()
        if row["error"] in UNAVAILABLE:
            raise RuntimeError(f"Provider unavailable ({row['error']}); partial ledger retained")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--arm", choices=["sol", "astra", "luna"], default="sol")
    parser.add_argument("--budget-usd", type=Decimal, required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    args = parser.parse_args()
    if not args.budget_usd.is_finite() or not 0 < args.budget_usd <= 10:
        parser.error("--budget-usd must be in (0, 10]")
    cases = load_packet(args.input.read_bytes(), args.sha256)
    args.output.mkdir(parents=True, exist_ok=False)  # never mix or overwrite runs
    (args.output / "manifest.json").write_text(json.dumps({"inputSha256": args.sha256.lower(),
            "model": MODELS[args.arm], "reasoning": "low", "budgetUsd": str(args.budget_usd),
            "planned": len(cases), "synthetic": True}) + "\n", encoding="utf-8")
    with (OpenAI(api_key=args.key_file.read_text(encoding="utf-8").strip(), max_retries=0, timeout=45) as client,
          (args.output / "calls.jsonl").open("x", encoding="utf-8") as ledger,
          (args.output / "blind.jsonl").open("x", encoding="utf-8") as blind):
        collect(cases, lambda job: measure(client, args.arm, job, None, {}), ledger, blind, args.budget_usd)


if __name__ == "__main__":
    main()
