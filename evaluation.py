"""Rank one shared candidate set and then join independent labels."""
from collections import defaultdict

from sklearn.metrics import average_precision_score

from cases import case_key, connect, import_log, pseudonym, queue
from detector import score


def ratio(x, y):
    return x / y if y else None


def classification(labels, predictions):
    tp = sum(y == 1 and p for y, p in zip(labels, predictions))
    fp = sum(y == 0 and p for y, p in zip(labels, predictions))
    fn = sum(y == 1 and not p for y, p in zip(labels, predictions))
    tn = sum(y == 0 and not p for y, p in zip(labels, predictions))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "accuracy": ratio(tp + tn, len(labels)), "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": ratio(fp, fp + tn),
            "benign_alerts_per_1000": ratio(1000 * fp, fp + tn)}


def flow_metrics(labels, scores, rule_flags, threshold):
    model_flags = [value >= threshold for value in scores]
    return {"model": classification(labels, model_flags),
            "rules": classification(labels, rule_flags),
            "combined": classification(labels, [m or r for m, r in zip(model_flags, rule_flags)]),
            "model_average_precision": float(average_precision_score(labels, scores))
            if set(labels) == {0, 1} else None}


def evaluate(model, assets, captures, records):
    flow_labels, rule_flags, scores = [], [], []
    positives = defaultdict(set)
    hours = set()
    with connect(":memory:") as db:
        for capture, path in captures:
            with path.open(encoding="utf-8-sig") as file:
                import_log(db, file, capture, path.name, model, assets)
        secret = db.execute("SELECT value FROM settings WHERE name='key'").fetchone()[0]
        unknown = 0
        for capture, flow in records:
            hour = flow.case_start // 3600 * 3600
            hours.add((capture, hour))
            if flow.label is None:
                unknown += 1
                continue
            if flow.label:
                positives[capture, hour].add((capture, flow.case_start, pseudonym(secret, flow.source)))
            probability, _ = score(model, flow)
            flow_labels.append(flow.label)
            rule_flags.append(flow.rule > 0)
            scores.append(probability)
        hourly = []
        for capture, hour in sorted(hours):
            truth = positives[capture, hour]
            rankings = {policy: queue(db, capture, hour, policy)
                        for policy in ("rule", "model", "combined")}
            size = len(rankings["rule"])
            if any(len(ranked) != size for ranked in rankings.values()):
                raise RuntimeError("The ranking methods must share a candidate pool")
            metrics = {}
            for policy, ranked in rankings.items():
                metrics[policy] = {}
                for k in (5, 10):
                    reviewed = {case_key(row) for row in ranked[:k]}
                    hits = len(truth & reviewed)
                    metrics[policy][str(k)] = {
                        "hits": hits, "reviewed": len(reviewed),
                        "precision": ratio(hits, len(reviewed)),
                        "recall": ratio(hits, len(truth)), "missed": len(truth - reviewed),
                    }
            hourly.append({"capture": capture, "hour_utc_epoch": hour, "candidates": size,
                           "labelled_positive_groups": len(truth), "rankings": metrics})

    def summary(rows, k):
        return {policy: ratio(sum(row["rankings"][policy][str(k)]["precision"] for row in rows), len(rows))
                for policy in ("rule", "model", "combined")}

    eligible = [row for row in hourly if row["candidates"] >= 10]
    competitive = [row for row in hourly if row["candidates"] > 10]
    smaller = [row for row in hourly if 0 < row["candidates"] < 10]
    if unknown:
        # A queue containing unlabelled evidence cannot report exact ranking precision.
        ranking = {"status": "unavailable because reference labels are incomplete"}
        hourly = []
    else:
        p10 = summary(eligible, 10)
        ranking = {"eligible_hours_at_10": len(eligible), "competitive_hours_at_10": len(competitive),
                   "mean_precision_at_10": p10, "competitive_mean_precision_at_10": summary(competitive, 10),
                   "smaller_queue_mean_precision": summary(smaller, 10),
                   "mean_precision_at_5": summary([row for row in hourly if row["candidates"] >= 5], 5),
                   "combined_minus_rule_at_10": (p10["combined"] - p10["rule"]) if eligible else None}
    return {"model_id": model["id"], "unlabelled_flows": unknown,
            "flow_metrics": flow_metrics(flow_labels, scores, rule_flags, model["threshold"]),
            "ranking": ranking, "hours": hourly}

