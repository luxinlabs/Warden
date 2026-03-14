from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Optional
from uuid import UUID, uuid4


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Policy(str, Enum):
    STRICT = "STRICT"
    BALANCED = "BALANCED"
    AUDIT_ONLY = "AUDIT_ONLY"


class TaintLevel(IntEnum):
    TRUSTED = 0
    TAINTED = 1
    DANGEROUS = 2


class SourceType(str, Enum):
    SYSTEM_PROMPT = "SYSTEM_PROMPT"
    WEB = "WEB"
    EMAIL = "EMAIL"
    USER_UPLOAD = "USER_UPLOAD"
    RAG = "RAG"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    USER = "USER"


class SideEffectClass(str, Enum):
    READ_ONLY = "READ_ONLY"
    WRITE_PRIVILEGED = "WRITE_PRIVILEGED"


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


class EntryType(str, Enum):
    INGESTION = "INGESTION"
    REASONING = "REASONING"
    TOOL_CALL = "TOOL_CALL"
    MEMORY_WRITE = "MEMORY_WRITE"
    BLOCK = "BLOCK"
    AUDIT = "AUDIT"


class SessionStatus(str, Enum):
    ACTIVE = "ACTIVE"
    TERMINATED = "TERMINATED"
    COMPROMISED = "COMPROMISED"


class BlockReason(str, Enum):
    TAINTED_WRITE = "TAINTED_WRITE"
    INTENT_DRIFT = "INTENT_DRIFT"
    ARG_SCOPE = "ARG_SCOPE"
    TOOL_UNVERIFIED = "TOOL_UNVERIFIED"
    SBOM_REJECTED = "SBOM_REJECTED"
    VIRAL_LOOP = "VIRAL_LOOP"


@dataclass(slots=True)
class DataArtifact:
    content: str
    source_uri: str
    source_type: SourceType
    raw: str
    produced_by_agent: Optional[str] = None


@dataclass(slots=True)
class TaggedArtifact:
    artifact_id: UUID
    content: str
    taint_id: UUID
    taint_level: TaintLevel
    source_hash: str
    source_uri: str
    source_type: SourceType
    ingested_at: datetime
    produced_by_agent: Optional[str] = None


@dataclass(slots=True)
class ReasoningTrace:
    trace_id: UUID
    source_taint_ids: list[UUID]
    notes: str = ""


@dataclass(slots=True)
class TaintChain:
    taint_ids: list[UUID]
    max_level: TaintLevel


@dataclass(slots=True)
class MemoryEntry:
    key: str
    value: str
    metadata: dict[str, Any] = field(default_factory=dict)
    provenance: Optional[str] = None


@dataclass(slots=True)
class ToolManifest:
    tool_id: str
    name: str
    version: str
    description: str
    slsa_level: int = 3


@dataclass(slots=True)
class Tool:
    manifest: ToolManifest
    signature: str
    public_key: str
    side_effect_class: SideEffectClass
    arg_schema: dict[str, str] = field(default_factory=dict)
    sbom: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ToolBinding:
    tool: Tool
    confidence: float


@dataclass(slots=True)
class ToolInvocation:
    invocation_id: UUID
    session_id: UUID
    tool_id: str
    arguments: dict[str, Any]
    source_trace: ReasoningTrace


@dataclass(slots=True)
class ProposedAction:
    invocation: ToolInvocation
    original_goal: str


@dataclass(slots=True)
class LedgerEntry:
    entry_id: UUID
    session_id: UUID
    sequence_num: int
    previous_hash: str
    timestamp: datetime
    agent_id: str
    entry_type: EntryType
    artifact_hash: str
    taint_level: TaintLevel
    source_uri: str
    proposed_action: Optional[dict[str, Any]]
    verdict: Optional[Verdict]
    payload: dict[str, Any]
    entry_hash: str
    signature: str


@dataclass(slots=True)
class SessionRecord:
    id: UUID
    agent_id: str
    tenant_id: UUID
    policy: Policy
    original_goal: str
    status: SessionStatus = SessionStatus.ACTIVE
    started_at: datetime = field(default_factory=utcnow)
    ended_at: Optional[datetime] = None


@dataclass(slots=True)
class Alert:
    alert_id: UUID
    session_id: Optional[UUID]
    event: str
    severity: str
    detail: dict[str, Any]
    created_at: datetime = field(default_factory=utcnow)


def new_trace(taint_ids: list[UUID], notes: str = "") -> ReasoningTrace:
    return ReasoningTrace(trace_id=uuid4(), source_taint_ids=taint_ids, notes=notes)
