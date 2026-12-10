from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import stable_json_hash


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class AuditRecord:
    record_id: str
    prev_hash: str
    payload_hash: str
    record_hash: str
    timestamp_utc: str
    payload: dict[str, Any]


class AuditChain:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(self, payload: dict[str, Any]) -> AuditRecord:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        prev_hash = self._last_hash()
        payload_hash = stable_json_hash(payload)
        base = {
            "prev_hash": prev_hash,
            "payload_hash": payload_hash,
            "timestamp_utc": _utc_now(),
            "payload": payload,
        }
        record_hash = stable_json_hash(base)
        record = AuditRecord(
            record_id=f"audit-{record_hash[:12]}",
            prev_hash=prev_hash,
            payload_hash=payload_hash,
            record_hash=record_hash,
            timestamp_utc=base["timestamp_utc"],
            payload=payload,
        )
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record.__dict__, ensure_ascii=False, sort_keys=True) + "\n")
        return record

    def verify(self) -> bool:
        prev = "GENESIS"
        for row in self._read_rows():
            payload_hash = stable_json_hash(row["payload"])
            base = {
                "prev_hash": row["prev_hash"],
                "payload_hash": row["payload_hash"],
                "timestamp_utc": row["timestamp_utc"],
                "payload": row["payload"],
            }
            if row["prev_hash"] != prev:
                return False
            if row["payload_hash"] != payload_hash:
                return False
            if row["record_hash"] != stable_json_hash(base):
                return False
            prev = row["record_hash"]
        return True

    def _last_hash(self) -> str:
        rows = self._read_rows()
        return rows[-1]["record_hash"] if rows else "GENESIS"

    def _read_rows(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows
