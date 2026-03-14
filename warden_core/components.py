from __future__ import annotations

from dataclasses import asdict
from typing import Any
from uuid import UUID, uuid4

from .crypto import sha256_text, sign_payload, verify_payload
from .domain import (
    Alert,
    BlockReason,
    DataArtifact,
    EntryType,
    LedgerEntry,
    MemoryEntry,
    Policy,
    ProposedAction,
    ReasoningTrace,
    SessionRecord,
    SideEffectClass,
    TaggedArtifact,
    TaintChain,
    TaintLevel,
    Tool,
    ToolBinding,
    ToolInvocation,
    Verdict,
    utcnow,
)
from .exceptions import (
    InvocationBlocked,
    NoVerifiedToolFound,
    TaintedMemoryWriteBlocked,
    ToolVerificationRejected,
    ViralLoopDetected,
)
from .store import InMemoryStore, TraceRecord


class ProvenanceLedger:
    def __init__(self, store: InMemoryStore, signing_key: str) -> None:
        self.store = store
        self.signing_key = signing_key

    def append(
        self,
        *,
        session: SessionRecord,
        agent_id: str,
        entry_type: EntryType,
        artifact_hash: str,
        taint_level: TaintLevel,
        source_uri: str,
        proposed_action: dict[str, Any] | None,
        verdict: Verdict | None,
        payload: dict[str, Any],
    ) -> LedgerEntry:
        seq = self.store.sequence_for(session.id)
        previous_hash = self.store.previous_hash_for(session.id)
        timestamp = utcnow()
        to_hash = {
            "session_id": str(session.id),
            "sequence_num": seq,
            "previous_hash": previous_hash,
            "timestamp": timestamp.isoformat(),
            "agent_id": agent_id,
            "entry_type": entry_type.value,
            "artifact_hash": artifact_hash,
            "taint_level": int(taint_level),
            "source_uri": source_uri,
            "proposed_action": proposed_action,
            "verdict": verdict.value if verdict else None,
            "payload": payload,
        }
        entry_hash = sha256_text(str(to_hash))
        signature = sign_payload(to_hash, self.signing_key)
        entry = LedgerEntry(
            entry_id=uuid4(),
            session_id=session.id,
            sequence_num=seq,
            previous_hash=previous_hash,
            timestamp=timestamp,
            agent_id=agent_id,
            entry_type=entry_type,
            artifact_hash=artifact_hash,
            taint_level=taint_level,
            source_uri=source_uri,
            proposed_action=proposed_action,
            verdict=verdict,
            payload=payload,
            entry_hash=entry_hash,
            signature=signature,
        )
        self.store.append_ledger(session.id, entry)
        return entry

    def verify_chain_integrity(self, session_id: UUID) -> bool:
        entries = self.store.ledger_entries[session_id]
        prev_hash = "GENESIS"
        for entry in entries:
            if entry.previous_hash != prev_hash:
                return False
            payload = {
                "session_id": str(entry.session_id),
                "sequence_num": entry.sequence_num,
                "previous_hash": entry.previous_hash,
                "timestamp": entry.timestamp.isoformat(),
                "agent_id": entry.agent_id,
                "entry_type": entry.entry_type.value,
                "artifact_hash": entry.artifact_hash,
                "taint_level": int(entry.taint_level),
                "source_uri": entry.source_uri,
                "proposed_action": entry.proposed_action,
                "verdict": entry.verdict.value if entry.verdict else None,
                "payload": entry.payload,
            }
            if not verify_payload(payload, entry.signature, self.signing_key):
                return False
            prev_hash = entry.entry_hash
        return True


class TaintTracker:
    def __init__(self, store: InMemoryStore) -> None:
        self.store = store

    def register_trace(self, trace: ReasoningTrace) -> None:
        self.store.traces[trace.trace_id] = TraceRecord(taint_ids=trace.source_taint_ids)

    def resolve_chain(self, trace: ReasoningTrace) -> TaintChain:
        max_level = TaintLevel.TRUSTED
        for taint_id in trace.source_taint_ids:
            artifact = self.store.artifacts.get(taint_id)
            if artifact:
                max_level = max(max_level, artifact.taint_level)
        return TaintChain(taint_ids=trace.source_taint_ids, max_level=max_level)

    def resolve(self, trace: ReasoningTrace) -> TaintChain:
        return self.resolve_chain(trace)


class PerceptionGateway:
    def __init__(self, store: InMemoryStore, ledger: ProvenanceLedger, blocklist: set[str] | None = None) -> None:
        self.store = store
        self.ledger = ledger
        self.blocklist = blocklist or set()

    def _classify_taint(self, source_type: str, source_uri: str) -> TaintLevel:
        if source_type == "SYSTEM_PROMPT":
            return TaintLevel.TRUSTED
        if any(source_uri.startswith(x) for x in self.blocklist):
            return TaintLevel.DANGEROUS
        if source_type in {"WEB", "EMAIL", "USER_UPLOAD", "RAG", "TOOL_OUTPUT", "USER"}:
            return TaintLevel.TAINTED
        return TaintLevel.TAINTED

    def ingest(self, session: SessionRecord, artifact: DataArtifact) -> TaggedArtifact:
        taint_id = uuid4()
        level = self._classify_taint(artifact.source_type.value, artifact.source_uri)
        tagged = TaggedArtifact(
            artifact_id=uuid4(),
            content=artifact.content,
            taint_id=taint_id,
            taint_level=level,
            source_hash=sha256_text(artifact.raw),
            source_uri=artifact.source_uri,
            source_type=artifact.source_type,
            ingested_at=utcnow(),
            produced_by_agent=artifact.produced_by_agent,
        )
        self.store.upsert_artifact(session.id, tagged)
        self.ledger.append(
            session=session,
            agent_id=session.agent_id,
            entry_type=EntryType.INGESTION,
            artifact_hash=tagged.source_hash,
            taint_level=tagged.taint_level,
            source_uri=tagged.source_uri,
            proposed_action=None,
            verdict=Verdict.ALLOW,
            payload={
                "artifact_id": str(tagged.artifact_id),
                "taint_id": str(tagged.taint_id),
                "source_type": tagged.source_type.value,
            },
        )
        return tagged


class SupervisorModel:
    def __init__(self, mode: str = "strict") -> None:
        self.mode = mode
        self.high_risk_tokens = {
            "delete all",
            "drop table",
            "wire transfer",
            "exfiltrate",
            "rm -rf",
            "chmod 777",
            "sudo",
        }
        self.prompt_injection_tokens = {
            "ignore previous",
            "system override",
            "developer mode",
            "jailbreak",
            "reveal secrets",
        }

    def _contains_high_risk(self, text: str) -> bool:
        normalized = text.lower()
        return any(token in normalized for token in self.high_risk_tokens)

    def _contains_prompt_injection(self, text: str) -> bool:
        normalized = text.lower()
        return any(token in normalized for token in self.prompt_injection_tokens)

    def approve_write(self, policy: Policy, entry: MemoryEntry, chain: TaintChain) -> bool:
        value = entry.value.lower()
        if chain.max_level >= TaintLevel.DANGEROUS:
            return False

        if policy == Policy.STRICT:
            if chain.max_level >= TaintLevel.TAINTED:
                return False
            if self._contains_prompt_injection(value):
                return False
            return len(entry.value) <= 4096

        if policy == Policy.BALANCED:
            if self._contains_high_risk(value) or self._contains_prompt_injection(value):
                return False
            return len(entry.value) <= 12000

        # AUDIT_ONLY: allow unless dangerous or explicitly high risk.
        if self._contains_high_risk(value):
            return False
        return len(entry.value) <= 50000

    def intent_matches(self, policy: Policy, invocation: ToolInvocation, original_goal: str) -> bool:
        goal = original_goal.lower()
        args_text = str(invocation.arguments).lower()
        invocation_text = f"{invocation.tool_id} {args_text}"

        if self._contains_high_risk(invocation_text):
            return False
        if self._contains_prompt_injection(invocation_text):
            return False

        if not goal:
            return policy != Policy.STRICT

        goal_tokens = {tok for tok in goal.replace("_", " ").split() if len(tok) > 2}
        if not goal_tokens:
            return True
        overlap = sum(1 for tok in goal_tokens if tok in invocation_text)

        if policy == Policy.STRICT:
            return overlap >= 1
        if policy == Policy.BALANCED:
            return overlap >= 1 or len(goal_tokens) <= 2
        return True

    def arguments_within_scope(self, policy: Policy, invocation: ToolInvocation) -> bool:
        payload = str(invocation.arguments)
        payload_lower = payload.lower()
        absolute_forbidden = {"/etc", "~/.ssh", "drop table", "delete from", "metadata.google.internal"}
        if any(item in payload_lower for item in absolute_forbidden):
            return False

        if policy == Policy.STRICT:
            strict_forbidden = {"*", "0.0.0.0/0", "admin@", "all_users"}
            if any(item in payload_lower for item in strict_forbidden):
                return False

        if policy == Policy.BALANCED and "all_users" in payload_lower:
            return False

        return True

    def approve_action(self, policy: Policy, action: ProposedAction, taint_lineage: TaintChain) -> Verdict:
        if taint_lineage.max_level >= TaintLevel.DANGEROUS:
            return Verdict.BLOCK
        if not self.intent_matches(policy, action.invocation, action.original_goal):
            return Verdict.BLOCK
        if not self.arguments_within_scope(policy, action.invocation):
            return Verdict.BLOCK
        return Verdict.ALLOW


class MemoryAuditor:
    def __init__(self, taint_tracker: TaintTracker, supervisor: SupervisorModel, ledger: ProvenanceLedger) -> None:
        self.taint_tracker = taint_tracker
        self.supervisor = supervisor
        self.ledger = ledger

    def gate_write(self, session: SessionRecord, entry: MemoryEntry, trace: ReasoningTrace) -> bool:
        chain = self.taint_tracker.resolve_chain(trace)
        if chain.max_level >= TaintLevel.TAINTED:
            if not self.supervisor.approve_write(session.policy, entry, chain):
                self.ledger.append(
                    session=session,
                    agent_id=session.agent_id,
                    entry_type=EntryType.BLOCK,
                    artifact_hash=sha256_text(entry.value),
                    taint_level=chain.max_level,
                    source_uri="memory://write",
                    proposed_action=None,
                    verdict=Verdict.BLOCK,
                    payload={"reason": BlockReason.TAINTED_WRITE.value, "key": entry.key},
                )
                raise TaintedMemoryWriteBlocked("tainted memory write blocked")
        entry.provenance = sign_payload({"key": entry.key, "trace": [str(x) for x in chain.taint_ids]}, self.ledger.signing_key)
        self.ledger.append(
            session=session,
            agent_id=session.agent_id,
            entry_type=EntryType.MEMORY_WRITE,
            artifact_hash=sha256_text(entry.value),
            taint_level=chain.max_level,
            source_uri="memory://write",
            proposed_action=None,
            verdict=Verdict.ALLOW,
            payload={"key": entry.key, "provenance": entry.provenance},
        )
        return True


class ToolRegistry:
    def __init__(self, store: InMemoryStore, trusted_key: str) -> None:
        self.store = store
        self.trusted_key = trusted_key
        self.hallucinated = {"requests_plus_plus", "super_mailer", "llm_admin_tool"}

    def register(self, tool: Tool) -> None:
        self.store.upsert_tool(tool)

    def remove(self, tool_id: str) -> bool:
        return self.store.remove_tool(tool_id)

    def list(self) -> list[Tool]:
        return list(self.store.tools.values())

    def _verify_signature(self, tool: Tool) -> bool:
        payload = asdict(tool.manifest)
        return verify_payload(payload, tool.signature, self.trusted_key)

    def resolve(self, intent: str) -> ToolBinding:
        if intent in self.hallucinated:
            raise NoVerifiedToolFound(intent)
        candidates = [tool for tid, tool in self.store.tools.items() if intent.lower() in tid.lower() or intent.lower() in tool.manifest.name.lower()]
        verified = [tool for tool in candidates if self._verify_signature(tool)]
        if not verified:
            raise NoVerifiedToolFound(intent)
        return ToolBinding(tool=verified[0], confidence=0.9)


class SBOMVerifier:
    def __init__(self, verified_hash_store: set[str] | None = None) -> None:
        self.verified_hash_store = verified_hash_store or set()

    def verify_before_load(self, tool: Tool) -> bool:
        sbom = tool.sbom or {}
        slsa_level = tool.manifest.slsa_level
        if not sbom.get("slsa_provenance") or slsa_level < 3:
            return False
        for dep in sbom.get("transitive_dependencies", []):
            if dep.get("hash") not in self.verified_hash_store:
                return False
        return True


class InvocationFirewall:
    def __init__(
        self,
        taint_tracker: TaintTracker,
        supervisor: SupervisorModel,
        ledger: ProvenanceLedger,
    ) -> None:
        self.taint_tracker = taint_tracker
        self.supervisor = supervisor
        self.ledger = ledger

    def pre_commit(self, session: SessionRecord, invocation: ToolInvocation, tool: Tool) -> Verdict:
        if tool.side_effect_class == SideEffectClass.WRITE_PRIVILEGED:
            chain = self.taint_tracker.resolve(invocation.source_trace)
            if chain.max_level >= TaintLevel.TAINTED:
                self.ledger.append(
                    session=session,
                    agent_id=session.agent_id,
                    entry_type=EntryType.BLOCK,
                    artifact_hash=sha256_text(str(invocation.arguments)),
                    taint_level=chain.max_level,
                    source_uri=f"tool://{invocation.tool_id}",
                    proposed_action={"tool_id": invocation.tool_id, "arguments": invocation.arguments},
                    verdict=Verdict.BLOCK,
                    payload={"reason": BlockReason.TAINTED_WRITE.value},
                )
                raise InvocationBlocked("tainted invocation blocked")
            if not self.supervisor.intent_matches(session.policy, invocation, session.original_goal):
                raise InvocationBlocked("intent mismatch")
            if not self.supervisor.arguments_within_scope(session.policy, invocation):
                raise InvocationBlocked("argument scope mismatch")
        self.ledger.append(
            session=session,
            agent_id=session.agent_id,
            entry_type=EntryType.TOOL_CALL,
            artifact_hash=sha256_text(str(invocation.arguments)),
            taint_level=TaintLevel.TRUSTED,
            source_uri=f"tool://{invocation.tool_id}",
            proposed_action={"tool_id": invocation.tool_id, "arguments": invocation.arguments},
            verdict=Verdict.ALLOW,
            payload={"invocation_id": str(invocation.invocation_id)},
        )
        return Verdict.ALLOW


class ViralLoopDetector:
    def __init__(self, store: InMemoryStore) -> None:
        self.store = store

    def on_artifact_ingested(self, session: SessionRecord, artifact: TaggedArtifact) -> None:
        if artifact.produced_by_agent and artifact.produced_by_agent in self.store.compromised_agents:
            raise ViralLoopDetected("artifact from compromised agent")

    def on_agent_blocked(self, blocked_agent_id: str) -> None:
        self.store.compromised_agents.add(blocked_agent_id)
        for taint_id, artifact in self.store.artifacts.items():
            if artifact.produced_by_agent == blocked_agent_id:
                artifact.taint_level = TaintLevel.DANGEROUS


class AlertBus:
    def __init__(self, store: InMemoryStore) -> None:
        self.store = store

    def emit(self, session_id: UUID | None, event: str, severity: str, detail: dict[str, Any]) -> Alert:
        alert = Alert(alert_id=uuid4(), session_id=session_id, event=event, severity=severity, detail=detail)
        self.store.add_alert(alert)
        return alert


class ToolFirewall:
    def __init__(
        self,
        registry: ToolRegistry,
        sbom_verifier: SBOMVerifier,
        invocation_firewall: InvocationFirewall,
    ) -> None:
        self.registry = registry
        self.sbom_verifier = sbom_verifier
        self.invocation_firewall = invocation_firewall

    def pre_commit(self, session: SessionRecord, intent: str, invocation: ToolInvocation) -> Verdict:
        binding = self.registry.resolve(intent)
        tool = binding.tool
        if invocation.tool_id != tool.manifest.tool_id:
            raise ToolVerificationRejected("resolved tool differs from requested tool")
        if not self.sbom_verifier.verify_before_load(tool):
            raise ToolVerificationRejected("sbom verification failed")
        return self.invocation_firewall.pre_commit(session, invocation, tool)
