"""Prepare a model, import captures and evaluate an analyst's review budget."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
import random
import sys

from cases import connect, import_log
from detector import fit, load
from evaluation import evaluate
from flows import digest, read_assets, read_zeek

ROOT = Path(__file__).resolve().parent
DEMO = ROOT / "run" / "demo"


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=2, allow_nan=False)
        file.write("\n")


def path_spec(value):
    name, separator, path = value.partition("=")
    if not separator or not name.strip() or not path:
        raise argparse.ArgumentTypeError("Use CAPTURE=FILE for each input")
    return name.strip(), Path(path)


def file_hash(path):
    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def read_captures(inputs):
    names = set()
    files = set()
    fingerprints = set()
    manifest = []
    records = []
    for capture, path in inputs:
        sha = file_hash(path)
        if capture in names or sha in files:
            raise ValueError("Each capture and file must appear once in this run")
        names.add(capture)
        files.add(sha)
        record_ids = {}
        counts = {"benign": 0, "malicious": 0, "unlabelled": 0, "rejected": 0, "duplicates": 0}
        with path.open(encoding="utf-8-sig") as source:
            for _, flow, error in read_zeek(source):
                if error:
                    counts["rejected"] += 1
                    continue
                identity = (flow.started, flow.source, flow.destination, flow.duration,
                            flow.sent, flow.received, flow.state)
                if flow.uid in record_ids:
                    if record_ids[flow.uid] != (identity, flow.label):
                        raise ValueError(f"Conflicting records for a connection in {capture}")
                    counts["duplicates"] += 1
                    continue
                record_ids[flow.uid] = (identity, flow.label)
                fingerprints.add(digest(identity))
                counts[{None: "unlabelled", 0: "benign", 1: "malicious"}[flow.label]] += 1
                records.append((capture, flow))
        if not record_ids:
            raise ValueError(f"{capture} has no valid Zeek flow records")
        manifest.append({"capture": capture, "file": path.name, "sha256": sha, **counts})
    return records, manifest, fingerprints


def ensure_disjoint(left, right, stage):
    names = {x["capture"] for x in left} & {x["capture"] for x in right}
    checksums = {x["sha256"] for x in left} & {x["sha256"] for x in right}
    if names or checksums:
        raise ValueError(f"Capture names or files overlap in {stage}")


def train(train_inputs, validation_inputs, output):
    tr, tr_manifest, tr_flows = read_captures(train_inputs)
    va, va_manifest, va_flows = read_captures(validation_inputs)
    ensure_disjoint(tr_manifest, va_manifest, "training and validation")
    if tr_flows & va_flows:
        raise ValueError("Identical flow observations occur in both training and validation")
    model = fit([f for _, f in tr if f.label is not None], [f for _, f in va if f.label is not None],
                {"train": tr_manifest, "validation": va_manifest,
                 "flow_fingerprints_sha256": digest(sorted(tr_flows | va_flows))})
    write_json(output, model)
    return model


def read_inventory(path):
    if path is None:
        return {}
    with path.open(encoding="utf-8-sig", newline="") as file:
        return read_assets(file)


def demo_capture(path, seed):
    rng = random.Random(seed)
    start = 1735725600 + 86400 * seed
    with path.open("x", encoding="utf-8") as file:
        index = 0
        for hour in range(3):
            for interval in range(12):
                for source in range(6):
                    suspicious = rng.random() < 0.22
                    for _ in range(2):
                        index += 1
                        state = rng.choice(("S0", "REJ", "SF")) if suspicious else rng.choice(
                            ("S0", "REJ", "SF", "SF", "SF"))
                        n = rng.randint(1, 8) if suspicious else rng.randint(1, 25)
                        row = {"ts": start + hour * 3600 + interval * 300 + rng.randint(0, 120),
                               "uid": f"D{seed}_{index}", "id.orig_h": f"192.0.2.{10 + source}",
                               "id.resp_h": f"198.51.100.{rng.randint(1, 3)}", "conn_state": state,
                               "duration": round(rng.uniform(0.02, 7 if suspicious else 20), 3),
                               "orig_pkts": n, "resp_pkts": 0 if state == "S0" else rng.randint(0, n),
                               "label": int(suspicious and rng.random() < 0.77)}
                        file.write(json.dumps(row) + "\n")


def run_demo(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for name, seed in (("train", 11), ("validation", 12), ("holdout", 13)):
        demo_capture(folder / f"{name}.jsonl", seed)
    inventory_path = folder / "assets.csv"
    with inventory_path.open("x", encoding="utf-8") as file:
        file.write("address,criticality\n198.51.100.1,0\n198.51.100.2,0.5\n198.51.100.3,1\n")
    assets = read_inventory(inventory_path)
    model = train([("demo-train", folder / "train.jsonl")],
                  [("demo-validation", folder / "validation.jsonl")], folder / "model.json")
    capture_path = folder / "holdout.jsonl"
    capture = [("demo-holdout", capture_path)]
    records, manifest, _ = read_captures(capture)
    result = evaluate(model, assets, capture, records)
    write_json(folder / "report.json", {**result, "inputs": manifest, "data": "synthetic"})
    with connect(folder / "cases.sqlite3") as db, capture_path.open(encoding="utf-8") as file:
        imported = import_log(db, file, capture[0][0], capture_path.name, model, assets)
    print(json.dumps({"import": imported, "ranking": result["ranking"]}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo")
    demo.add_argument("--output", type=Path, default=DEMO)
    learn = commands.add_parser("train")
    learn.add_argument("--train", type=path_spec, required=True, action="append")
    learn.add_argument("--validation", type=path_spec, required=True, action="append")
    learn.add_argument("--output", type=Path, required=True)
    for name in ("import", "evaluate"):
        command = commands.add_parser(name)
        command.add_argument("--capture", type=path_spec, required=True,
                             action="append" if name == "evaluate" else "store")
        command.add_argument("--model", type=Path, required=True)
        command.add_argument("--assets", type=Path)
        command.add_argument("--db" if name == "import" else "--output", type=Path, required=True)

    args = parser.parse_args()
    try:
        if args.command == "demo":
            run_demo(args.output)
        elif args.command == "train":
            model = train(args.train, args.validation, args.output)
            print(json.dumps(model["validation"], indent=2))
        else:
            model = load(args.model)
            assets = read_inventory(args.assets)
            if args.command == "import":
                capture, path = args.capture
                with connect(args.db) as db, path.open(encoding="utf-8-sig") as file:
                    print(json.dumps(import_log(db, file, capture, path.name, model, assets), indent=2))
            else:
                records, manifest, _ = read_captures(args.capture)
                for name in ("train", "validation"):
                    ensure_disjoint(model["inputs"][name], manifest, f"{name} and evaluation")
                result = evaluate(model, assets, args.capture, records)
                write_json(args.output, {**result, "inputs": manifest})
                print(json.dumps(result["ranking"], indent=2))
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

