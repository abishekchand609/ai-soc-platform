"""Freeze and evaluate the recorded-data SOC study."""
import argparse
import json
import platform
from collections import Counter
from pathlib import Path

import numpy
import scipy

from cases import connect, import_log
from detector import load, score
from evaluation import evaluate, flow_metrics, ratio
from flows import digest
from lab import file_hash, read_captures, train, write_json
from ton_iot import read_network_csv

PARTITIONS = {
    "train": ("CTU-IoT-Malware-Capture-20-1", "CTU-IoT-Malware-Capture-21-1",
              "CTU-IoT-Malware-Capture-42-1", "CTU-Honeypot-Capture-4-1"),
    "validation": ("CTU-IoT-Malware-Capture-44-1", "CTU-IoT-Malware-Capture-8-1",
                   "CTU-Honeypot-Capture-5-1"),
    "holdout": ("CTU-IoT-Malware-Capture-3-1", "CTU-IoT-Malware-Capture-34-1",
                "CTU-Honeypot-Capture-7-1"),
}
SOURCE = Path(__file__).resolve().parent
CODE_FILES = ("study.py", "ton_iot.py", "flows.py", "detector.py", "cases.py",
              "evaluation.py", "lab.py", "requirements.txt")
ASSET_SEED = "soc-research-sensitivity-2026-v1"
TON_REVISION = "ed5bc29125a5d057be27b8b251ec3170adaa9cf4"


def partition(root, name):
    return [(capture, root / f"{capture}.log") for capture in PARTITIONS[name]]


def protocol():
    return {"partitions": {k: list(v) for k, v in PARTITIONS.items()},
            "review_budgets": [5, 10], "risk_points": {"model": 80, "asset": 20},
            "asset_sensitivity_seed": ASSET_SEED, "ton_iot_revision": TON_REVISION,
            "code_sha256": {name: file_hash(SOURCE / name) for name in CODE_FILES},
            "runtime": {"python": platform.python_version(), "numpy": numpy.__version__,
                        "scipy": scipy.__version__}}


def freeze(dataset, output):
    output.mkdir(parents=True, exist_ok=True)
    model = train(partition(dataset, "train"), partition(dataset, "validation"), output / "model.json")
    write_json(output / "protocol.json", {**protocol(), "model_id": model["id"]})
    print(json.dumps({"model_id": model["id"], "threshold": model["threshold"],
                      "validation": model["validation"]}, indent=2))


def evaluate_ton(model, path):
    labels, probabilities, rules = [], [], []
    errors = Counter()
    with path.open(encoding="utf-8-sig", newline="") as source:
        for _, row, error in read_network_csv(source):
            if error:
                errors[error] += 1
                continue
            probability, _ = score(model, row)
            labels.append(row.label)
            probabilities.append(probability)
            rules.append(row.rule)
    if set(labels) != {0, 1}:
        raise ValueError("The TON_IoT sample needs both benign and malicious labels")
    return {"dataset": "TON_IoT network benchmark CSV",
            "model_id": model["id"], "inputs": {"sha256": file_hash(path), "revision": TON_REVISION,
            "benign": labels.count(0), "malicious": labels.count(1), "rejected": sum(errors.values()),
            "rejection_reasons": dict(errors)},
            "flow_metrics": flow_metrics(labels, probabilities, rules, model["threshold"]),
            "ranking": {"status": "unavailable. The supplied network CSV has no timestamps."}}


def capture_summary(result):
    output = {}
    for row in result["hours"]:
        output.setdefault(row["capture"], []).append(row)
    methods = ("rule", "model", "combined")
    return {capture: {
        "occupied_hours": len(rows),
        "eligible_hours_at_10": sum(row["candidates"] >= 10 for row in rows),
        "competitive_hours_at_10": sum(row["candidates"] > 10 for row in rows),
        "missed_at_10_over_all_hours": {
            method: sum(row["rankings"][method]["10"]["missed"] for row in rows) for method in methods
        },
        "mean_precision_at_10": {
            method: ratio(sum(row["rankings"][method]["10"]["precision"]
                              for row in rows if row["candidates"] >= 10),
                          sum(row["candidates"] >= 10 for row in rows)) for method in methods
        }
    } for capture, rows in output.items()}


def holdout(dataset, ton_csv, output):
    model = load(output / "model.json")
    frozen = json.loads((output / "protocol.json").read_text(encoding="utf-8"))
    if frozen != {**protocol(), "model_id": model["id"]}:
        raise ValueError("The frozen model, runtime or study protocol changed")
    # Recheck the original captures so a copied or partially overlapping holdout fails.
    fit_fingerprints = set()
    for name in ("train", "validation"):
        _, manifest, fingerprints = read_captures(partition(dataset, name))
        if manifest != model["inputs"][name]:
            raise ValueError(f"The frozen {name} inputs changed")
        fit_fingerprints.update(fingerprints)
    captures = partition(dataset, "holdout")
    flows, manifest, fingerprints = read_captures(captures)
    if fit_fingerprints & fingerprints:
        raise ValueError("Identical observations occur in the holdout and development data")
    for row in manifest:
        if row["rejected"] or row["unlabelled"]:
            raise ValueError(f"Resolve malformed or unlabelled holdout flows in {row['capture']}")

    # Equal tiers form the primary analysis. Pseudorandom tiers only test sensitivity.
    neutral = evaluate(model, {}, captures, flows)
    addresses = {flow.destination for _, flow in flows}
    assigned = {address: (int(digest([ASSET_SEED, address])[:8], 16) % 3) / 2 for address in addresses}
    weighted = evaluate(model, assigned, captures, flows)
    ton = evaluate_ton(model, ton_csv)
    write_json(output / "iot23.json", {**neutral, "inputs": manifest,
               "per_capture": capture_summary(neutral),
               "asset_sensitivity": {**weighted["ranking"], "per_capture": capture_summary(weighted),
                                     "tier_counts": dict(Counter(assigned.values()))}})
    write_json(output / "toniot.json", ton)
    with connect(output / "cases.sqlite3") as db:
        for capture, path in captures:
            with path.open(encoding="utf-8-sig") as file:
                import_log(db, file, capture, path.name, model, {})
    print(json.dumps({"iot23": neutral["ranking"], "toniot": ton["flow_metrics"]}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("freeze", "holdout"))
    parser.add_argument("--iot23-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--toniot", type=Path)
    args = parser.parse_args()
    if args.stage == "freeze":
        freeze(args.iot23_dir, args.output)
    elif args.toniot:
        holdout(args.iot23_dir, args.toniot, args.output)
    else:
        parser.error("--toniot is required for the holdout stage")


if __name__ == "__main__":
    main()

