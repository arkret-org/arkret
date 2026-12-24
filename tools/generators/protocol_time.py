"""Project the registered clock contract into the normative table and boundary vectors."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "spec/v1"
PAGE = "zh/conformance/scalability-constraints.md"
BEGIN = "<!-- protocol-time-begin -->"
END = "<!-- protocol-time-end -->"


def render(registry):
    sizes = {t["tolerance_id"]: t["value"] for t in registry["tolerances"]}
    lines = [
        BEGIN, "",
        "| 场景（ak.time_tolerance.*.v1） | 字段与阶段 | 时钟 | Δ 范围 (ms) | 寿命上限 (ms) | 截止 | 计时依据与上限 (ms) | 条件与来源 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in registry["scenarios"]:
        sid = row["scenario_id"]
        slug = sid.split(".")[2]
        w = row["window"]
        lo = w["min_delta_ms"]
        interval = "(−∞, 0]" if row["direction"] == "not_after_cut" else "—" if row["direction"] == "not_applicable" else (
            ("(−∞" if lo is None else ("[" if w["min_inclusive"] else "(") + str(lo))
            + f', {sizes[row["tolerance_id"]]}]'
        )
        links = [f'[正文](../{p[3:]})' for p in row["prose_bindings"] if p.split("#")[0] != PAGE]
        links += [f'[Schema](../../artifacts/{p.split("#")[0]})' for p in row["machine_bindings"]]
        unit = "（整数秒）" if w["precision_ms"] == 1000 else ""
        budget = w["max_elapsed_ms"] or "—"
        lines.append(
            f'| <a id="{sid}"></a>`{slug}` | `{w["subject"]}` · {w["phase"]} | '
            f'{w["clock"]}{unit} | {interval} | {w["max_lifetime_ms"] or "—"} | '
            f'{w["expiry"]} | {w["elapsed"]} {budget} | {w["rule"]} {" ".join(links)} |'
        )
    return "\n".join(lines + ["", END])


def window_cases(registry):
    cases = []
    for row in registry["scenarios"]:
        w = row["window"]
        step = w["precision_ms"]

        def edge(name, limit, verdict, unit=1):
            for offset in (-unit, 0, unit):
                cases.append({
                    "case_id": f"{row['scenario_id'].split('.')[2]}_{name}_{'below' if offset < 0 else 'above' if offset else 'equal'}",
                    "scenario_id": row["scenario_id"], "check": name,
                    "value_ms": limit + offset, "accepted": verdict(offset),
                })

        if w["min_delta_ms"] is not None:
            edge("minimum_delta", w["min_delta_ms"], lambda x: x >= 0 if w["min_inclusive"] else x > 0, step)
        if w["max_lifetime_ms"] is not None:
            edge("positive_lifetime", 0, lambda x: x > 0, step)
            edge("maximum_lifetime", w["max_lifetime_ms"], lambda x: x <= 0, step)
        if w["expiry"] == "strict":
            edge("now_minus_expiry", 0, lambda x: x < 0, step)
        if w["max_elapsed_ms"] is not None:
            edge("elapsed", w["max_elapsed_ms"], lambda x: x < 0)
        if w.get("max_remaining_ms"):
            edge("remaining", w["max_remaining_ms"], lambda x: x <= 0)
    return cases


def project(registry):
    sizes = {t["tolerance_id"]: t["value"] for t in registry["tolerances"]}
    cases = []
    for row in registry["scenarios"]:
        for case in row["boundary_cases"]:
            value = (0 if row["direction"] == "not_after_cut" else sizes[row["tolerance_id"]]) + case["beyond_limit_ms"]
            cases.append({
                "case_id": case["case_id"], "scenario_id": row["scenario_id"],
                "boundary": case["boundary"],
                "offset_ms": -value if case["boundary"].startswith("past") else value,
                "expected": {"accepted": case["accepted"]},
            })
    return cases


def main():
    artifacts = ROOT / "artifacts"
    registry = json.loads((artifacts / "registry/contract-registry.json").read_text("utf-8"))["protocol_time_tolerance_registry"]
    path = ROOT / PAGE
    before, rest = path.read_text("utf-8").split(BEGIN)
    _, after = rest.split(END)
    path.write_text(before + render(registry) + after, encoding="utf-8", newline="\n")
    path = artifacts / registry["fixture"]
    fixture = json.loads(path.read_text("utf-8"))
    fixture.update(cases=project(registry), window_cases=window_cases(registry))
    path.write_text(json.dumps(fixture, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
