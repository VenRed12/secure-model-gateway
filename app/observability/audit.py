from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from app.database import GatewayDatabase

logger = logging.getLogger("gateway.audit")


class AuditLogger:
    def __init__(self, db: GatewayDatabase, jsonl_path: Path):
        self.db = db
        self.jsonl_path = jsonl_path
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        request_id: str,
        client_id: str,
        stage: str,
        action: str,
        reason: str | None = None,
        latency_ms: float | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        event = {
            "request_id": request_id,
            "client_id": client_id,
            "stage": stage,
            "action": action,
            "reason": reason,
            "latency_ms": latency_ms,
            "details": details or {},
        }
        logger.info(json.dumps(event, sort_keys=True))
        self.db.record_audit(
            request_id=request_id,
            client_id=client_id,
            stage=stage,
            action=action,
            reason=reason,
            latency_ms=latency_ms,
            details=details or {},
        )
        with self.jsonl_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
