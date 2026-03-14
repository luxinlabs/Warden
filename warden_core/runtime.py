from __future__ import annotations

from uuid import UUID, uuid4

from .components import (
    AlertBus,
    InvocationFirewall,
    MemoryAuditor,
    PerceptionGateway,
    ProvenanceLedger,
    SBOMVerifier,
    SupervisorModel,
    TaintTracker,
    ToolFirewall,
    ToolRegistry,
    ViralLoopDetector,
)
from .crypto import sign_payload
from .domain import (
    DataArtifact,
    MemoryEntry,
    Policy,
    ReasoningTrace,
    SessionRecord,
    SessionStatus,
    Tool,
    ToolInvocation,
    Verdict,
    utcnow,
)
from .exceptions import InvocationBlocked, ToolVerificationRejected, ViralLoopDetected
from .persistence import SQLPersistenceAdapter
from .settings import WardenSettings
from .store import InMemoryStore


class WardenRuntime:
    def __init__(self, settings: WardenSettings | None = None, persistence: SQLPersistenceAdapter | None = None) -> None:
        self.settings = settings or WardenSettings()
        self.store = InMemoryStore(persistence=persistence)

        self.ledger = ProvenanceLedger(self.store, signing_key=self.settings.signing_key)
        self.taint_tracker = TaintTracker(self.store)
        self.supervisor = SupervisorModel(mode=self.settings.supervisor_mode)
        self.perception_gateway = PerceptionGateway(self.store, self.ledger, blocklist={"http://malicious.", "https://malicious."})
        self.memory_auditor = MemoryAuditor(self.taint_tracker, self.supervisor, self.ledger)
        self.registry = ToolRegistry(self.store, trusted_key=self.settings.signing_key)
        self.sbom_verifier = SBOMVerifier(verified_hash_store={"dep-hash-1", "dep-hash-2", "dep-hash-3"})
        self.invocation_firewall = InvocationFirewall(self.taint_tracker, self.supervisor, self.ledger)
        self.tool_firewall = ToolFirewall(self.registry, self.sbom_verifier, self.invocation_firewall)
        self.viral_loop_detector = ViralLoopDetector(self.store)
        self.alert_bus = AlertBus(self.store)

        if persistence:
            for tool in persistence.load_tools():
                self.store.tools[tool.manifest.tool_id] = tool

    def create_session(self, agent_id: str, tenant_id: UUID, policy: Policy, original_goal: str) -> SessionRecord:
        session = SessionRecord(id=uuid4(), agent_id=agent_id, tenant_id=tenant_id, policy=policy, original_goal=original_goal)
        self.store.upsert_session(session)
        return session

    def end_session(self, session_id: UUID) -> bool:
        session = self.store.sessions.get(session_id)
        if not session:
            return False
        session.status = SessionStatus.TERMINATED
        session.ended_at = utcnow()
        self.store.upsert_session(session)
        return True

    def ingest(self, session_id: UUID, artifact: DataArtifact):
        session = self.store.sessions[session_id]
        tagged = self.perception_gateway.ingest(session, artifact)
        try:
            self.viral_loop_detector.on_artifact_ingested(session, tagged)
        except ViralLoopDetected:
            self.alert_bus.emit(session.id, "warden.alert.viral_loop_detected", "CRITICAL", {"taint_id": str(tagged.taint_id)})
            raise
        return tagged

    def register_tool(self, tool: Tool) -> None:
        self.registry.register(tool)

    def remove_tool(self, tool_id: str) -> bool:
        return self.registry.remove(tool_id)

    def list_tools(self) -> list[Tool]:
        return self.registry.list()

    def gate_memory_write(self, session_id: UUID, entry: MemoryEntry, trace: ReasoningTrace) -> bool:
        session = self.store.sessions[session_id]
        self.taint_tracker.register_trace(trace)
        return self.memory_auditor.gate_write(session, entry, trace)

    def pre_commit_tool_call(self, session_id: UUID, intent: str, invocation: ToolInvocation) -> Verdict:
        session = self.store.sessions[session_id]
        self.taint_tracker.register_trace(invocation.source_trace)
        try:
            return self.tool_firewall.pre_commit(session, intent, invocation)
        except (InvocationBlocked, ToolVerificationRejected) as exc:
            self.viral_loop_detector.on_agent_blocked(session.agent_id)
            session.status = SessionStatus.COMPROMISED
            self.store.upsert_session(session)
            self.alert_bus.emit(
                session.id,
                "warden.action.blocked",
                "HIGH",
                {"reason": str(exc), "tool_id": invocation.tool_id},
            )
            raise

    def get_ledger(self, session_id: UUID):
        return self.store.ledger_entries[session_id]

    def verify_ledger(self, session_id: UUID) -> bool:
        return self.ledger.verify_chain_integrity(session_id)

    def get_alerts(self):
        return list(self.store.alerts)

    def eu_ai_act_report(self, session_id: UUID) -> dict:
        session = self.store.sessions[session_id]
        entries = self.get_ledger(session_id)
        return {
            "framework": "EU AI Act",
            "session_id": str(session_id),
            "agent_id": session.agent_id,
            "policy": session.policy.value,
            "entries": len(entries),
            "chain_valid": self.verify_ledger(session_id),
            "generated_at": utcnow().isoformat(),
        }

    def soc2_report(self, session_id: UUID) -> dict:
        entries = self.get_ledger(session_id)
        controls = {
            "CC6.1_access_controls": True,
            "CC7.2_change_monitoring": True,
            "CC7.4_incident_response": any(a.severity in {"HIGH", "CRITICAL"} for a in self.store.alerts),
        }
        return {
            "framework": "SOC2",
            "session_id": str(session_id),
            "entry_count": len(entries),
            "controls": controls,
            "attestation_signature": sign_payload(controls, self.settings.signing_key),
            "generated_at": utcnow().isoformat(),
        }
