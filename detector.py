"""Train and freeze a small logistic regression model using local compute."""
import json
import math
from pathlib import Path

import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from sklearn.preprocessing import StandardScaler

from flows import digest

FEATURES = ("log duration", "log packets sent", "log packets received",
            "duration missing", "sent missing", "received missing", "unanswered", "rejected")


def numbers(flow):
    return [flow.duration, flow.sent, flow.received]


def vector(flow, medians):
    values = numbers(flow)
    return ([math.log1p(m if v is None else v) for v, m in zip(values, medians)]
            + [int(v is None) for v in values] + [int(flow.state == "S0"), int(flow.state == "REJ")])


def operating_point(labels, probabilities, cap):
    fpr, recall, thresholds = roc_curve(labels, probabilities, drop_intermediate=False)
    positives = sum(labels)
    negatives = len(labels) - positives
    points = []
    for false_rate, sensitivity, threshold in zip(fpr, recall, thresholds):
        if not np.isfinite(threshold) or not sensitivity:
            continue
        tp = sensitivity * positives
        fp = false_rate * negatives
        precision = tp / (tp + fp)
        f1 = 2 * precision * sensitivity / (precision + sensitivity)
        points.append((float(false_rate), float(sensitivity), float(precision), float(f1), float(threshold)))
    matching = [p for p in points if p[0] <= cap]
    if matching:
        return max(matching, key=lambda p: (p[1], p[2], p[4])), True
    return max(points, key=lambda p: (p[3], p[2], p[4])), False


def fit(training, validation, manifest):
    labels = [f.label for f in training]
    validation_labels = [f.label for f in validation]
    if set(labels) != {0, 1} or set(validation_labels) != {0, 1}:
        raise ValueError("Training and validation each need benign and malicious examples")
    medians = []
    for column in zip(*(numbers(f) for f in training)):
        observed = [v for v in column if v is not None]
        medians.append(float(np.median(observed)) if observed else 0.0)
    x = [vector(f, medians) for f in training]
    scaler = StandardScaler().fit(x)
    valid = scaler.transform([vector(f, medians) for f in validation])
    transformed = scaler.transform(x)
    choices = []
    for strength in (0.1, 1.0, 10.0):
        model = LogisticRegression(C=strength, solver="lbfgs", max_iter=1000)
        model.fit(transformed, labels)
        point, met_cap = operating_point(validation_labels, model.predict_proba(valid)[:, 1], 0.05)
        fpr, recall, precision, f1, threshold = point
        choices.append(((met_cap, recall if met_cap else f1, precision, -strength),
                        model, fpr, recall, precision, threshold, met_cap))
    _, chosen, fpr, recall, precision, threshold, met_cap = max(choices, key=lambda c: c[0])
    frozen = {"schema": 1, "features": list(FEATURES), "median": medians,
              "mean": scaler.mean_.tolist(), "scale": scaler.scale_.tolist(),
              "weights": chosen.coef_[0].tolist(), "intercept": float(chosen.intercept_[0]),
              "threshold": threshold, "c": chosen.C, "sklearn": sklearn_version,
              "validation": {"fpr": fpr, "recall": recall, "precision": precision,
                             "within_5_percent_fpr": met_cap}, "inputs": manifest}
    frozen["id"] = digest(frozen)
    return frozen


def load(path):
    frozen = json.loads(Path(path).read_text(encoding="utf-8"))
    identifier = frozen.pop("id", None)
    if frozen.get("schema") != 1 or frozen.get("features") != list(FEATURES) or digest(frozen) != identifier:
        raise ValueError("Model file has changed or uses an unsupported schema")
    frozen["id"] = identifier
    return frozen


def score(model, flow):
    feature_values = vector(flow, model["median"])
    contributions = [
        (value - mean) / scale * weight for value, mean, scale, weight
        in zip(feature_values, model["mean"], model["scale"], model["weights"])
    ]
    log_odds = math.fsum(contributions) + model["intercept"]
    probability = 1 / (1 + math.exp(-max(-700, min(700, log_odds))))
    index = max(range(len(FEATURES)), key=lambda i: abs(contributions[i]))
    return probability, f"{FEATURES[index]} ({contributions[index]:+.2f} log-odds)"

