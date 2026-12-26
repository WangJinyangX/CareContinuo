from collections import Counter
from decimal import Decimal
from math import ceil
from pathlib import Path
from statistics import median

import json
import re

RATE_SNAPSHOT = json.loads(Path(__file__).with_name("rates.json").read_text(encoding="utf-8"), parse_float=Decimal)


def estimate(model: str | None, usage: dict | None) -> Decimal | None:
    rates = RATE_SNAPSHOT["models"].get(re.sub(r"-\d{4}-\d{2}-\d{2}$", "", model or ""))
    if not usage or not rates or usage["cachedInputTokens"] is None:
        return None
    inputs, outputs = usage["inputTokens"], usage["outputTokens"]
    cached, writes = usage["cachedInputTokens"], usage.get("cacheWriteTokens") or 0
    if inputs > 272_000 or cached + writes > inputs:
        return None
    quantities = (inputs - cached - writes, cached, writes, outputs)
    return sum(n * rate for n, rate in zip(quantities, rates, strict=True)) / Decimal(1_000_000)


def read_rows(path: Path) -> tuple[list[dict], str]:
    if not path.exists():
        return [], ""
    rows = []
    separator = ""
    with path.open(encoding="utf-8") as file:
        for line in file:
            rows.append(json.loads(line))
            if not line.endswith("\n"):
                separator = "\n"
    return rows, separator


def summarize(rows: list[dict]) -> dict:
    scores = [row["score"] for row in rows if row["repeat"] == 1]
    count = {name: sum(row[name] for row in scores) for name in (
        "expected", "predicted", "matched", "dated", "grounded", "correct", "expectedConflicts", "predictedConflicts",
        "conflictsMatched", "passed",
    )}
    precision = count["correct"] / count["predicted"] if count["predicted"] else 0
    recall = count["correct"] / count["expected"] if count["expected"] else 0
    latency = sorted(row["attempt"]["elapsedMs"] for row in rows if row.get("attempt"))
    known = [Decimal(row["estimatedUsd"]) for row in rows if row.get("estimatedUsd") is not None]
    usage = [row["attempt"]["usage"] for row in rows if row.get("attempt") and row["attempt"].get("usage")]
    holdout = [row for row in rows if row["split"] == "holdout" and row["repeat"] == 1]
    successes = sum(row["score"]["passed"] for row in rows)
    return {**count, "cases": len(scores), "holdoutPassed": sum(row["score"]["passed"] for row in holdout),
            "holdoutCases": len(holdout), "criticalFailures": sum(row["score"]["criticalFailed"] for row in rows),
            "calls": len(rows), "usageKnown": len(usage), "costKnown": len(known),
            "tokens": {key: sum(item.get(key) or 0 for item in usage) for key in
                       ("inputTokens", "outputTokens", "cachedInputTokens", "cacheWriteTokens", "reasoningTokens")},
            "modelResults": dict(Counter(row["attempt"].get("returnedModel") or "unknown" for row in rows if row.get("attempt"))),
            "precision": precision, "recall": recall, "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0,
            "p50Ms": median(latency) if latency else None,
            "p95Ms": latency[ceil(0.95 * len(latency)) - 1] if latency else None,
            "knownCostUsd": str(sum(known)), "costPerCaseUsd": str(sum(known) / len(rows)) if rows and len(known) == len(rows) else None,
            "costPerPassedUsd": str(sum(known) / successes) if successes and len(known) == len(rows) else None,
            "errors": dict(Counter(row["error"] for row in rows if row.get("error")))}


def evaluation_plan(cases: list[dict], arms: list[str], repeats: int) -> dict:
    return {(arm, case["id"], repeat): case
            for repeat in range(1, repeats + 1) for case in cases for arm in arms
            if repeat == 1 or (case["critical"] and arm != "release-sol")}


def validate_rows(plan: dict, rows: list[dict]) -> set:
    completed = set()
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"Invalid evaluation row {index}")
        key = (row.get("arm"), row.get("case"), row.get("repeat"))
        if not isinstance(key[0], str) or not isinstance(key[1], str) or type(key[2]) is not int or key not in plan:
            raise ValueError(f"Unexpected evaluation call at row {index}")
        if key in completed:
            raise ValueError(f"Duplicate evaluation call at row {index}")
        if any(row.get(field) != plan[key][field] for field in ("split", "group")):
            raise ValueError(f"Evaluation labels differ at row {index}")
        completed.add(key)
    return completed


def quality_gate(result: dict) -> bool:
    return (result["holdoutCases"] == 8 and result["passed"] >= 30 and result["holdoutPassed"] >= 7
            and result["criticalFailures"] == 0
            and min(result["precision"], result["recall"]) >= .90)


def write_report(directory: Path, cases: list[dict], rows: list[dict], arms: list[str], repeats: int, manifest: dict) -> bool:
    plan = evaluation_plan(cases, arms, repeats)
    missing = plan.keys() - validate_rows(plan, rows)
    buckets = {arm: [row for row in rows if row["arm"] == arm] for arm in arms}
    totals = {arm: summarize(results) for arm, results in buckets.items()}
    for arm, total in totals.items():
        total["complete"] = not any(key[0] == arm for key in missing)
        total["qualityGate"] = total["complete"] and quality_gate(total)
    complete = not missing
    baseline = totals.get("sol")
    selection = {}
    for arm in ("astra", "luna"):
        if not baseline or arm not in totals:
            continue
        candidate = totals[arm]
        regressed = [case["id"] for case in cases if passed(buckets["sol"], case["id"]) is True
                     and passed(buckets[arm], case["id"]) is False]
        def group_passes(key):
            return Counter(row["group"] for row in buckets[key] if row["repeat"] == 1 and row["score"]["passed"])
        meets_groups = all(group_passes(arm)[group] >= count for group, count in group_passes("sol").items())
        cost, base_cost = candidate["costPerPassedUsd"], baseline["costPerPassedUsd"]
        comparable = baseline["qualityGate"] and candidate["qualityGate"] and meets_groups
        if comparable and candidate["passed"] > baseline["passed"]:
            finding = "质量提升，按估算费用和延迟权衡"
        elif (comparable and candidate["passed"] == baseline["passed"] and cost is not None and base_cost is not None
              and Decimal(cost) < Decimal(base_cost) and candidate["p95Ms"] <= baseline["p95Ms"]):
            finding = "达到降本条件"
        else:
            finding = "保留 Sol，候选未达到预定替换条件"
        selection[arm] = {"finding": finding, "regressedCases": regressed,
                          "improvedCases": [case["id"] for case in cases if passed(buckets[arm], case["id"]) is True
                                            and passed(buckets["sol"], case["id"]) is False]}
    evidence = {"complete": complete, "manifest": manifest, "models": totals, "selection": selection}
    (directory / "summary.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    current_models_passed = all(total["qualityGate"] for arm, total in totals.items() if arm != "release-sol")
    lines = ["# CareContinuo Agent 合成评测", "", f"对照覆盖 {'完整' if complete else '未完成'}。"
             "费用包含有用量记录的失败请求，P95 使用最近秩计算。上线配置保留 Sol。", "",
             "| 运行组 | 质量验收 | 首轮通过 | 留出集 | 精确率 | 召回率 | F1 | 关键失败 | 耗时 P50 / P95 ms | 用量覆盖 | 已知费用 USD | 每通过样本 USD |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for arm, item in totals.items():
        per_pass = f"{Decimal(item['costPerPassedUsd']):.6f}" if item["costPerPassedUsd"] is not None else "未知"
        acceptance = "历史对照" if arm == "release-sol" else ("通过" if item["qualityGate"] else "未通过")
        lines.append(f"| {arm} | {acceptance} | {item['passed']}/{item['cases']} | {item['holdoutPassed']}/{item['holdoutCases']} | "
                     f"{item['precision']:.1%} | {item['recall']:.1%} | {item['f1']:.1%} | {item['criticalFailures']} | "
                     f"{item['p50Ms']} / {item['p95Ms']} | {item['usageKnown']}/{item['calls']} | "
                     f"{Decimal(item['knownCostUsd']):.6f} | {per_pass} |")
    lines.extend(["", "## 模型取舍", ""])
    for arm, result in selection.items():
        lines.append(f"- {arm} — {result['finding']}。改善 {', '.join(result['improvedCases']) or '无'}，"
                     f"退化 {', '.join(result['regressedCases']) or '无'}。")
    lines.extend(["", "## 用例对照", "", "| 用例 | 分组 | " + " | ".join(arms) + " |",
                  "|---|---|" + "---|" * len(arms)])
    for case in cases:
        cells = []
        for arm in arms:
            tested = [row for row in buckets[arm] if row["case"] == case["id"]]
            cells.append("<br>".join(f"{row['repeat']} {'通过' if row['score']['passed'] else ', '.join(row['score']['issues']) or '失败'}"
                                    for row in tested) or "未运行")
        lines.append(f"| {case['id']} | {case['group']} | " + " | ".join(cells) + " |")
    (directory / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return complete and current_models_passed


def passed(rows: list[dict], case_id: str) -> bool | None:
    return next((row["score"]["passed"] for row in rows if row["case"] == case_id and row["repeat"] == 1), None)
