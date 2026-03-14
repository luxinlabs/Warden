from __future__ import annotations

from dataclasses import asdict
from typing import Callable
from uuid import UUID

from sqlalchemy.orm import Session

from warden_api.db_models import ArtifactORM, LedgerEntryORM, SessionORM, ToolRegistryORM
from warden_core.domain import Alert, LedgerEntry, SessionRecord, SideEffectClass, TaggedArtifact, Tool, ToolManifest


class SQLPersistenceAdapter:
    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self.session_factory = session_factory

    def upsert_session(self, session: SessionRecord) -> None:
        with self.session_factory() as db:
            record = db.get(SessionORM, str(session.id))
            if record is None:
                record = SessionORM(
                    id=str(session.id),
                    agent_id=session.agent_id,
                    tenant_id=str(session.tenant_id),
                    policy=session.policy.value,
                    status=session.status.value,
                    original_goal=session.original_goal,
                    started_at=session.started_at,
                    ended_at=session.ended_at,
                )
                db.add(record)
            else:
                record.status = session.status.value
                record.ended_at = session.ended_at
                record.policy = session.policy.value
                record.original_goal = session.original_goal
            db.commit()

    def upsert_artifact(self, session_id: UUID, artifact: TaggedArtifact) -> None:
        with self.session_factory() as db:
            record = ArtifactORM(
                id=str(artifact.artifact_id),
                session_id=str(session_id),
                source_uri=artifact.source_uri,
                source_type=artifact.source_type.value,
                content_hash=artifact.source_hash,
                taint_level=artifact.taint_level.name,
                produced_by_agent=artifact.produced_by_agent,
                ingested_at=artifact.ingested_at,
            )
            db.add(record)
            db.commit()

    def upsert_tool(self, tool: Tool) -> None:
        with self.session_factory() as db:
            existing = db.get(ToolRegistryORM, tool.manifest.tool_id)
            if existing is None:
                existing = ToolRegistryORM(
                    tool_id=tool.manifest.tool_id,
                    name=tool.manifest.name,
                    version=tool.manifest.version,
                    side_effect_class=tool.side_effect_class.value,
                    sbom=tool.sbom,
                    slsa_level=tool.manifest.slsa_level,
                    public_key=tool.public_key,
                    manifest_signature=tool.signature,
                )
                db.add(existing)
            else:
                existing.name = tool.manifest.name
                existing.version = tool.manifest.version
                existing.side_effect_class = tool.side_effect_class.value
                existing.sbom = tool.sbom
                existing.slsa_level = tool.manifest.slsa_level
                existing.public_key = tool.public_key
                existing.manifest_signature = tool.signature
            db.commit()

    def remove_tool(self, tool_id: str) -> None:
        with self.session_factory() as db:
            existing = db.get(ToolRegistryORM, tool_id)
            if existing is not None:
                db.delete(existing)
                db.commit()

    def save_ledger_entry(self, entry: LedgerEntry) -> None:
        with self.session_factory() as db:
            db_entry = LedgerEntryORM(
                id=str(entry.entry_id),
                session_id=str(entry.session_id),
                sequence_num=entry.sequence_num,
                previous_hash=entry.previous_hash,
                entry_type=entry.entry_type.value,
                payload=entry.payload,
                entry_hash=entry.entry_hash,
                signature=entry.signature,
                created_at=entry.timestamp,
            )
            db.add(db_entry)
            db.commit()

    def save_alert(self, alert: Alert) -> None:
        # Alerts are currently persisted through ledger BLOCK/AUDIT entries and in-memory cache.
        # This hook exists for future expansion to dedicated alerts storage.
        _ = alert

    def load_tools(self) -> list[Tool]:
        with self.session_factory() as db:
            rows = db.query(ToolRegistryORM).all()
            tools: list[Tool] = []
            for row in rows:
                manifest = ToolManifest(
                    tool_id=row.tool_id,
                    name=row.name,
                    version=row.version,
                    description=row.name,
                    slsa_level=row.slsa_level or 0,
                )
                tools.append(
                    Tool(
                        manifest=manifest,
                        signature=row.manifest_signature,
                        public_key=row.public_key,
                        side_effect_class=SideEffectClass(row.side_effect_class),
                        arg_schema={},
                        sbom=row.sbom,
                    )
                )
            return tools
