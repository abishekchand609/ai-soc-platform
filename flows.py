"""Read local Zeek connection logs and normalise the fields used by the project."""
import csv
import ipaddress
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256

STATES = {"S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR",
          "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
HEADER_FIELDS = {"ts", "uid", "id.orig_h", "id.resp_h", "conn_state",
                 "duration", "orig_pkts", "resp_pkts"}


@dataclass(frozen=True)
class Flow:
    uid: str
    started: float
    source: str
    destination: str
    state: str
    duration: float | None
    sent: int | None
    received: int | None
    label: int | None

    @property
    def finished(self):
        return self.started + (self.duration or 0)

    @property
    def rule(self):
        return {"S0": 2, "REJ": 1}.get(self.state, 0)

    @property
    def case_start(self):
        return math.floor(self.finished / 300) * 300


def digest(values):
    return sha256(json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def optional(value, convert):
    if value is None or value in ("", "-", "(empty)"):
        return None
    result = convert(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError("negative or non-finite duration or packet count")
    return result


def parse_flow(row):
    started = float(row["ts"])
    uid = row["uid"]
    if not isinstance(uid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", uid):
        raise ValueError("invalid connection ID")
    state = row["conn_state"]
    if state not in STATES:
        raise ValueError("unrecognised connection state")
    duration = optional(row.get("duration"), float)
    if not math.isfinite(started) or not 0 <= started <= started + (duration or 0) < 253402300799:
        raise ValueError("invalid timestamp")
    label = str(row.get("label", "")).strip().casefold()
    return Flow(uid, started, str(ipaddress.ip_address(row["id.orig_h"])),
                str(ipaddress.ip_address(row["id.resp_h"])), state,
                duration, optional(row.get("orig_pkts"), int),
                optional(row.get("resp_pkts"), int),
                {"benign": 0, "malicious": 1, "0": 0, "1": 1}.get(label))


def read_zeek(lines):
    """Yield (line number, flow, error) for JSON lines, Zeek TSV and labelled IoT-23 TSV."""
    fields = None
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#fields"):
            fields = line.split()[1:]
            if not HEADER_FIELDS <= set(fields):
                raise ValueError("Zeek header is missing required connection fields")
            continue
        if line.startswith("#"):
            continue
        try:
            if line.startswith("{"):
                row = json.loads(line)
            elif fields:
                # Older IoT-23 releases separate the trailing labels with spaces.
                values = line.split()
                if len(values) != len(fields):
                    raise ValueError("column count does not match the Zeek header")
                row = dict(zip(fields, values))
            else:
                raise ValueError("expected Zeek JSON lines or a TSV with a #fields header")
            yield number, parse_flow(row), None
        except (KeyError, TypeError, ValueError, OverflowError) as error:
            yield number, None, str(error) if isinstance(error, KeyError) else "invalid connection record"


def read_assets(lines):
    reader = csv.DictReader(lines)
    if not reader.fieldnames or not {"address", "criticality"} <= set(reader.fieldnames):
        raise ValueError("Asset CSV requires address and criticality columns")
    assets = {}
    for row in reader:
        address = str(ipaddress.ip_address(row["address"].strip()))
        tier = float(row["criticality"])
        if tier not in (0, 0.5, 1) or address in assets:
            raise ValueError("Assign each asset one tier of 0, 0.5 or 1")
        assets[address] = tier
    return assets


def utc(timestamp):
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

