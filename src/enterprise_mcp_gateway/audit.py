"""SQLite-backed immutable hash-chained audit trail and two-step write approval store."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from enterprise_mcp_gateway.pii import scrub_value
from enterprise_mcp_gateway.schemas import (
    ApprovalStatus,
    AuditDecision,
    AuditRecord,
    PendingApproval,
)

GENESIS_HASH = "0" * 64


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def compute_payload_sha256(tool_name: str, payload: dict[str, Any]) -> str:
    """Hash canonical write-tool payload so approval tickets are bound to exact parameters."""
    canonical = json.dumps(
        {"tool_name": tool_name, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_audit_hash(
    *,
    seq: int,
    event_id: str,
    timestamp: str,
    tool_name: str,
    caller_subject: str,
    tenant_id: str,
    caller_roles: list[str],
    decision: AuditDecision,
    reason: str,
    scrubbed_arguments: dict[str, Any],
    trace_id: str,
    latency_ms: float,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "event_id": event_id,
            "timestamp": timestamp,
            "tool_name": tool_name,
            "caller_subject": caller_subject,
            "tenant_id": tenant_id,
            "caller_roles": caller_roles,
            "decision": decision.value,
            "reason": reason,
            "scrubbed_arguments": scrubbed_arguments,
            "trace_id": trace_id,
            "latency_ms": latency_ms,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditAndApprovalStore:
    """Stores tamper-evident MCP audit logs and approval-gated write tickets in SQLite."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_records (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    caller_subject TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    caller_roles_json TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    scrubbed_arguments_json TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS pending_approvals (
                    approval_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    scrubbed_arguments_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approved_by TEXT,
                    decision_notes TEXT,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                """
            )

    def append_audit(
        self,
        *,
        tool_name: str,
        caller_subject: str,
        tenant_id: str,
        caller_roles: list[str],
        decision: AuditDecision,
        reason: str,
        raw_arguments: dict[str, Any],
        trace_id: str,
        latency_ms: float,
    ) -> AuditRecord:
        """Scrub PII from arguments and append a hash-chained immutable audit record."""
        scrubbed = scrub_value(raw_arguments)
        assert isinstance(scrubbed, dict)
        clean_reason = str(scrub_value(reason))

        with self._conn:
            last = self._conn.execute(
                "SELECT seq, event_hash FROM audit_records ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = int(last["seq"]) + 1 if last else 1
            prev_hash = str(last["event_hash"]) if last else GENESIS_HASH
            event_id = f"aud-{uuid.uuid4().hex[:12]}"
            timestamp = _utc_now_iso()
            rounded_latency = round(max(0.0, latency_ms), 2)
            event_hash = _compute_audit_hash(
                seq=seq,
                event_id=event_id,
                timestamp=timestamp,
                tool_name=tool_name,
                caller_subject=caller_subject,
                tenant_id=tenant_id,
                caller_roles=caller_roles,
                decision=decision,
                reason=clean_reason,
                scrubbed_arguments=scrubbed,
                trace_id=trace_id,
                latency_ms=rounded_latency,
                prev_hash=prev_hash,
            )
            self._conn.execute(
                """
                INSERT INTO audit_records (
                    seq, event_id, timestamp, tool_name, caller_subject, tenant_id,
                    caller_roles_json, decision, reason, scrubbed_arguments_json,
                    trace_id, latency_ms, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    event_id,
                    timestamp,
                    tool_name,
                    caller_subject,
                    tenant_id,
                    json.dumps(caller_roles),
                    decision.value,
                    clean_reason,
                    json.dumps(scrubbed, sort_keys=True),
                    trace_id,
                    rounded_latency,
                    prev_hash,
                    event_hash,
                ),
            )

        return AuditRecord(
            seq=seq,
            event_id=event_id,
            timestamp=timestamp,
            tool_name=tool_name,
            caller_subject=caller_subject,
            tenant_id=tenant_id,
            caller_roles=caller_roles,
            decision=decision,
            reason=clean_reason,
            scrubbed_arguments=scrubbed,
            trace_id=trace_id,
            latency_ms=rounded_latency,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

    def create_approval_ticket(
        self,
        *,
        tool_name: str,
        requested_by: str,
        tenant_id: str,
        payload_for_hash: dict[str, Any],
    ) -> PendingApproval:
        """Stage a pending write approval bound to the SHA-256 digest of the arguments."""
        approval_id = f"apr-{uuid.uuid4().hex[:10]}"
        payload_hash = compute_payload_sha256(tool_name, payload_for_hash)
        scrubbed = scrub_value(payload_for_hash)
        assert isinstance(scrubbed, dict)
        created_at = _utc_now_iso()

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO pending_approvals (
                    approval_id, tool_name, requested_by, tenant_id, payload_sha256,
                    scrubbed_arguments_json, status, approved_by, decision_notes,
                    created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL)
                """,
                (
                    approval_id,
                    tool_name,
                    requested_by,
                    tenant_id,
                    payload_hash,
                    json.dumps(scrubbed, sort_keys=True),
                    ApprovalStatus.PENDING.value,
                    created_at,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            assert row is not None
            return self._row_to_approval(row)

    def approve_ticket(
        self,
        approval_id: str,
        *,
        approver_subject: str,
        tenant_id: str,
        notes: str = "",
    ) -> PendingApproval:
        """Approve a pending write request, enforcing separation of duties (no self-approval)."""
        with self._conn:
            row = self._conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown approval_id: {approval_id}")
            ticket = self._row_to_approval(row)
            if ticket.tenant_id != tenant_id:
                raise PermissionError("Cross-tenant approval is prohibited.")
            if ticket.requested_by == approver_subject:
                raise PermissionError("Separation of duties: requester cannot self-approve.")
            if ticket.status != ApprovalStatus.PENDING:
                raise ValueError(f"Approval {approval_id} is already {ticket.status.value}.")

            resolved_at = _utc_now_iso()
            self._conn.execute(
                """
                UPDATE pending_approvals
                SET status = ?, approved_by = ?, decision_notes = ?, resolved_at = ?
                WHERE approval_id = ?
                """,
                (
                    ApprovalStatus.APPROVED.value,
                    approver_subject,
                    str(scrub_value(notes)),
                    resolved_at,
                    approval_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_approval(updated)

    def consume_approved_ticket(
        self,
        approval_id: str,
        *,
        tool_name: str,
        tenant_id: str,
        payload_for_hash: dict[str, Any],
    ) -> PendingApproval:
        """Verify and atomically consume an approved ticket matching the exact payload hash."""
        expected_hash = compute_payload_sha256(tool_name, payload_for_hash)
        with self._conn:
            row = self._conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise PermissionError(f"Approval ticket '{approval_id}' does not exist.")
            ticket = self._row_to_approval(row)
            if ticket.tenant_id != tenant_id:
                raise PermissionError("Approval ticket belongs to a different tenant.")
            if ticket.tool_name != tool_name:
                raise PermissionError("Approval ticket was issued for a different tool.")
            if ticket.status != ApprovalStatus.APPROVED:
                raise PermissionError(
                    f"Approval ticket '{approval_id}' is not approved "
                    f"(status={ticket.status.value})."
                )
            if ticket.payload_sha256 != expected_hash:
                raise PermissionError("Write arguments do not match the approved payload hash.")

            self._conn.execute(
                "UPDATE pending_approvals SET status = ? WHERE approval_id = ?",
                (ApprovalStatus.CONSUMED.value, approval_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_approval(updated)

    def list_audit_records(self) -> list[AuditRecord]:
        rows = self._conn.execute("SELECT * FROM audit_records ORDER BY seq ASC").fetchall()
        return [self._row_to_audit(row) for row in rows]

    def verify_chain(self) -> tuple[bool, list[str]]:
        """Verify SHA-256 hash chain continuity across every stored audit record."""
        records = self.list_audit_records()
        errors: list[str] = []
        expected_prev = GENESIS_HASH
        expected_seq = 1
        for rec in records:
            if rec.seq != expected_seq:
                errors.append(f"Sequence gap at {rec.event_id}: expected {expected_seq}")
            if rec.prev_hash != expected_prev:
                errors.append(f"Broken prev_hash at seq={rec.seq} ({rec.event_id})")
            recomputed = _compute_audit_hash(
                seq=rec.seq,
                event_id=rec.event_id,
                timestamp=rec.timestamp,
                tool_name=rec.tool_name,
                caller_subject=rec.caller_subject,
                tenant_id=rec.tenant_id,
                caller_roles=rec.caller_roles,
                decision=rec.decision,
                reason=rec.reason,
                scrubbed_arguments=rec.scrubbed_arguments,
                trace_id=rec.trace_id,
                latency_ms=rec.latency_ms,
                prev_hash=rec.prev_hash,
            )
            if recomputed != rec.event_hash:
                errors.append(f"Hash mismatch at seq={rec.seq} ({rec.event_id})")
            expected_prev = rec.event_hash
            expected_seq = rec.seq + 1
        return len(errors) == 0, errors

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> AuditRecord:
        return AuditRecord(
            seq=int(row["seq"]),
            event_id=str(row["event_id"]),
            timestamp=str(row["timestamp"]),
            tool_name=str(row["tool_name"]),
            caller_subject=str(row["caller_subject"]),
            tenant_id=str(row["tenant_id"]),
            caller_roles=json.loads(str(row["caller_roles_json"])),
            decision=AuditDecision(str(row["decision"])),
            reason=str(row["reason"]),
            scrubbed_arguments=json.loads(str(row["scrubbed_arguments_json"])),
            trace_id=str(row["trace_id"]),
            latency_ms=float(row["latency_ms"]),
            prev_hash=str(row["prev_hash"]),
            event_hash=str(row["event_hash"]),
        )

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> PendingApproval:
        return PendingApproval(
            approval_id=str(row["approval_id"]),
            tool_name=str(row["tool_name"]),
            requested_by=str(row["requested_by"]),
            tenant_id=str(row["tenant_id"]),
            payload_sha256=str(row["payload_sha256"]),
            scrubbed_arguments=json.loads(str(row["scrubbed_arguments_json"])),
            status=ApprovalStatus(str(row["status"])),
            approved_by=row["approved_by"],
            decision_notes=row["decision_notes"],
            created_at=str(row["created_at"]),
            resolved_at=row["resolved_at"],
        )
