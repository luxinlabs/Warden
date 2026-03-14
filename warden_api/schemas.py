from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field


class SessionCreateRequest(BaseModel):
    agent_id: str
    tenant_id: UUID
    policy: Literal["STRICT", "BALANCED", "AUDIT_ONLY"] = "STRICT"
    original_goal: str


class SessionResponse(BaseModel):
    id: UUID
    agent_id: str
    tenant_id: UUID
    policy: str
    status: str


class IngestRequest(BaseModel):
    session_id: UUID
    content: str
    source_uri: str
    source_type: Literal["SYSTEM_PROMPT", "WEB", "EMAIL", "USER_UPLOAD", "RAG", "TOOL_OUTPUT", "USER"]
    raw: str | None = None
    produced_by_agent: str | None = None


class IngestResponse(BaseModel):
    artifact_id: UUID
    taint_id: UUID
    taint_level: str
    source_hash: str


class ReasoningTraceInput(BaseModel):
    trace_id: UUID
    source_taint_ids: list[UUID]
    notes: str = ""


class ToolPreCommitRequest(BaseModel):
    session_id: UUID
    intent: str
    invocation_id: UUID
    tool_id: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    source_trace: ReasoningTraceInput


class ToolPreCommitResponse(BaseModel):
    verdict: str


class MemoryGateWriteRequest(BaseModel):
    session_id: UUID
    key: str
    value: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    trace: ReasoningTraceInput


class MemoryGateWriteResponse(BaseModel):
    decision: str
    provenance: str | None = None


class ToolManifestIn(BaseModel):
    tool_id: str
    name: str
    version: str
    description: str
    slsa_level: int = 3


class ToolRegistrationRequest(BaseModel):
    manifest: ToolManifestIn
    signature: str
    public_key: str
    side_effect_class: Literal["READ_ONLY", "WRITE_PRIVILEGED"]
    arg_schema: dict[str, str] = Field(default_factory=dict)
    sbom: dict[str, Any] = Field(default_factory=dict)


class ToolOut(BaseModel):
    tool_id: str
    name: str
    version: str
    side_effect_class: str


class LedgerVerifyResponse(BaseModel):
    session_id: UUID
    chain_valid: bool


class AlertOut(BaseModel):
    alert_id: UUID
    session_id: UUID | None
    event: str
    severity: str
    detail: dict[str, Any]
    created_at: str


class DemoSeedRequest(BaseModel):
    sessions: int = 5


class DemoSeedResponse(BaseModel):
    tool_id: str
    sessions_created: list[UUID]
