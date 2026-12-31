"""Read TON_IoT network CSV features without fabricating capture times."""
import csv
from dataclasses import dataclass

from flows import STATES, optional

REQUIRED = {"duration", "src_pkts", "dst_pkts", "conn_state", "label"}


@dataclass(frozen=True)
class NetworkRecord:
    duration: float | None
    sent: int | None
    received: int | None
    state: str
    label: int

    @property
    def rule(self):
        return self.state in ("S0", "REJ")


def read_network_csv(lines):
    reader = csv.DictReader(lines)
    if not reader.fieldnames or not REQUIRED <= set(reader.fieldnames):
        raise ValueError("Expected TON_IoT network columns: " + ", ".join(sorted(REQUIRED)))
    for row in reader:
        try:
            if None in row or any(row[name] is None for name in REQUIRED):
                raise ValueError("unexpected column count")
            state = row["conn_state"].strip()
            if state not in STATES:
                raise ValueError("unknown connection state")
            label = row["label"].strip()
            if label not in {"0", "1"}:
                raise ValueError("expected binary label")
            record = NetworkRecord(optional(row["duration"], float), optional(row["src_pkts"], int),
                                   optional(row["dst_pkts"], int), state, int(label))
            yield reader.line_num, record, None
        except (ValueError, OverflowError) as error:
            yield reader.line_num, None, str(error)

