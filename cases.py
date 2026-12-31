"""SQLite storage, risk calculation and case review."""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import hmac
import secrets
import sqlite3

from detector import score
from flows import digest, read_zeek

POLICIES = {"rule": "rule_score", "model": "model_score", "combined": "risk"}
DEFAULT_TIER = 0.5
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS flow (
  id INTEGER PRIMARY KEY, capture TEXT NOT NULL, uid TEXT NOT NULL, fingerprint TEXT NOT NULL,
  source TEXT NOT NULL, destination TEXT NOT NULL, available REAL NOT NULL, bucket INTEGER NOT NULL,
  state TEXT NOT NULL, duration REAL, sent INTEGER, received INTEGER,
  model_score REAL NOT NULL, rule_score INTEGER NOT NULL, criticality REAL NOT NULL,
  tier_known INTEGER NOT NULL, risk REAL NOT NULL, candidate INTEGER NOT NULL,
  explanation TEXT NOT NULL, model_id TEXT NOT NULL, origin TEXT NOT NULL, line_number INTEGER NOT NULL,
  UNIQUE(capture, uid)
);
CREATE INDEX IF NOT EXISTS flow_case ON flow(capture, bucket, source);
CREATE TABLE IF NOT EXISTS review (
  id INTEGER PRIMARY KEY, capture TEXT NOT NULL, bucket INTEGER NOT NULL, source TEXT NOT NULL,
  disposition TEXT NOT NULL, note TEXT NOT NULL, recorded TEXT NOT NULL
);
"""


@contextmanager
def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=15)
    db.row_factory = sqlite3.Row
    try:
        db.executescript(SCHEMA)
        yield db
    finally:
        db.close()


def settings(db, name, value):
    db.execute("INSERT OR IGNORE INTO settings VALUES (?, ?)", (name, value))
    return db.execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone()[0]


def pseudonym(secret, address):
    return hmac.digest(bytes.fromhex(secret), address.encode(), "sha256").hex()[:24]


def assessment(model, flow, assets):
    probability, explanation = score(model, flow)
    tier = assets.get(flow.destination, DEFAULT_TIER)
    return probability, explanation, tier, 80 * probability + 20 * tier


def import_log(db, lines, capture, filename, model, assets):
    capture = capture.strip()
    if not capture or len(capture) > 100:
        raise ValueError("Enter a capture name between 1 and 100 characters")
    result = {"accepted": 0, "duplicates": 0, "rejected": 0, "examples": []}
    with db:
        if settings(db, "model", model["id"]) != model["id"]:
            raise ValueError("Choose a fresh database for a different model")
        inventory = digest(sorted(assets.items()))
        if settings(db, "inventory", inventory) != inventory:
            raise ValueError("Choose a fresh database for a different asset inventory")
        secret = settings(db, "key", secrets.token_hex(32))
        for line, flow, error in read_zeek(lines):
            if flow:
                signature = digest([flow.started, flow.source, flow.destination, flow.state,
                                    flow.duration, flow.sent, flow.received])
                existing = db.execute(
                    "SELECT fingerprint FROM flow WHERE capture=? AND uid=?", (capture, flow.uid)
                ).fetchone()
                if existing is not None:
                    if existing["fingerprint"] == signature:
                        result["duplicates"] += 1
                        continue
                    error = "conflicting connection ID within capture"
            if error is not None:
                result["rejected"] += 1
                if len(result["examples"]) < 10:
                    result["examples"].append({"line": line, "reason": error})
                continue
            model_score, reason, tier, risk = assessment(model, flow, assets)
            candidate = flow.rule > 0 or model_score >= model["threshold"]
            db.execute("""
                INSERT INTO flow(capture, uid, fingerprint, source, destination, available, bucket, state,
                                 duration, sent, received, model_score, rule_score, criticality, tier_known,
                                 risk, candidate, explanation, model_id, origin, line_number)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (capture, flow.uid, signature, pseudonym(secret, flow.source),
                      pseudonym(secret, flow.destination), flow.finished, flow.case_start, flow.state,
                      flow.duration, flow.sent, flow.received, model_score, flow.rule, tier,
                      flow.destination in assets, risk, candidate, reason, model["id"],
                      Path(filename).name, line))
            result["accepted"] += 1
    return result


def queue(db, capture, hour, policy, limit=None):
    order_column = POLICIES[policy]
    return db.execute(f"""
        SELECT capture, bucket, source, MIN(available) AS first_seen, MIN(uid) AS tie_id, COUNT(*) AS flows,
          SUM(candidate) AS flagged, MAX(CASE WHEN candidate THEN rule_score END) AS rule_score,
          MAX(CASE WHEN candidate THEN model_score END) AS model_score,
          MAX(CASE WHEN candidate THEN risk END) AS risk
        FROM flow WHERE capture=? AND bucket>=? AND bucket<? GROUP BY capture, bucket, source
        HAVING SUM(candidate)>0 ORDER BY {order_column} DESC, first_seen, bucket, tie_id LIMIT ?
        """, (capture, hour, hour + 3600, limit if limit is not None else -1)).fetchall()


def case_key(row):
    return row["capture"], row["bucket"], row["source"]


def evidence(db, key):
    return db.execute("""
        SELECT * FROM flow WHERE capture=? AND bucket=? AND source=?
        ORDER BY candidate DESC, risk DESC, available, uid
        """, key).fetchall()


def review(db, key, disposition, note):
    note = note.strip()
    if disposition not in {"Investigate", "Benign", "Needs context"} or not 1 <= len(note) <= 1000:
        raise ValueError("Choose a disposition and enter a reason of 1 to 1,000 characters")
    with db:
        if not db.execute(
            "SELECT 1 FROM flow WHERE capture=? AND bucket=? AND source=? AND candidate=1", key
        ).fetchone():
            raise ValueError("This case is unavailable")
        db.execute("""
            INSERT INTO review(capture,bucket,source,disposition,note,recorded) VALUES(?,?,?,?,?,?)
            """, (*key, disposition, note, datetime.now(timezone.utc).isoformat(timespec="seconds")))


def history(db, key):
    return db.execute("""
        SELECT disposition, note, recorded FROM review WHERE capture=? AND bucket=? AND source=?
        ORDER BY id DESC
        """, key).fetchall()


