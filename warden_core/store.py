from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from threading import Lock
from typing import Any, Protocol
from uuid import UUID

from .domain import Alert, LedgerEntry, SessionRecord, TaggedArtifact, Tool, TaintLevel


@dataclass
class TraceRecord:
    taint_ids: list[UUID]


class PersistenceAdapter(Protocol):
    def upsert_session(self, session: SessionRecord) -> None: ...
    def upsert_artifact(self, session_id: UUID, artifact: TaggedArtifact) -> None: ...
    def upsert_tool(self, tool: Tool) -> None: ...
    def remove_tool(self, tool_id: str) -> None: ...
    def save_ledger_entry(self, entry: LedgerEntry) -> None: ...
    def save_alert(self, alert: Alert) -> None: ...


class InMemoryStore:
    def __init__(self, persistence: PersistenceAdapter | None = None) -> None:
        self._lock = Lock()
        self.persistence = persistence
        self.sessions: dict[UUID, SessionRecord] = {}
        self.artifacts: dict[UUID, TaggedArtifact] = {}
        self.traces: dict[UUID, TraceRecord] = {}
        self.ledger_entries: dict[UUID, list[LedgerEntry]] = defaultdict(list)
        self.alerts: list[Alert] = []
        self.tools: dict[str, Tool] = {}
        self.compromised_agents: set[str] = set()
        self.shared_artifacts: dict[UUID, dict[str, Any]] = {}

    def append_ledger(self, session_id: UUID, entry: LedgerEntry) -> None:
        with self._lock:
            self.ledger_entries[session_id].append(entry)
        if self.persistence:
            self.persistence.save_ledger_entry(entry)

    def upsert_session(self, session: SessionRecord) -> None:
        self.sessions[session.id] = session
        if self.persistence:
            self.persistence.upsert_session(session)

    def upsert_artifact(self, session_id: UUID, artifact: TaggedArtifact) -> None:
        self.artifacts[artifact.taint_id] = artifact
        if self.persistence:
            self.persistence.upsert_artifact(session_id, artifact)

    def upsert_tool(self, tool: Tool) -> None:
        self.tools[tool.manifest.tool_id] = tool
        if self.persistence:
            self.persistence.upsert_tool(tool)

    def remove_tool(self, tool_id: str) -> bool:
        if tool_id in self.tools:
            del self.tools[tool_id]
            if self.persistence:
                self.persistence.remove_tool(tool_id)
            return True
        return False

    def add_alert(self, alert: Alert) -> None:
        self.alerts.append(alert)
        if self.persistence:
            self.persistence.save_alert(alert)

    def sequence_for(self, session_id: UUID) -> int:
        return len(self.ledger_entries[session_id]) + 1

    def previous_hash_for(self, session_id: UUID) -> str:
        entries = self.ledger_entries[session_id]
        return entries[-1].entry_hash if entries else "GENESIS"
