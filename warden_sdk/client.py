from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Any, AsyncIterator
from uuid import UUID, uuid4

import httpx


class Policy(str, Enum):
    STRICT = "STRICT"
    BALANCED = "BALANCED"
    AUDIT_ONLY = "AUDIT_ONLY"


@dataclass
class Warden:
    api_key: str
    base_url: str = "http://127.0.0.1:8000"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    async def create_session(self, agent_id: str, tenant_id: UUID, policy: Policy, original_goal: str) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.base_url, headers=self._headers(), timeout=10.0) as client:
            res = await client.post(
                "/v1/sessions",
                json={
                    "agent_id": agent_id,
                    "tenant_id": str(tenant_id),
                    "policy": policy.value,
                    "original_goal": original_goal,
                },
            )
            res.raise_for_status()
            return res.json()

    @asynccontextmanager
    async def session(
        self,
        agent_id: str,
        tenant_id: UUID,
        policy: Policy = Policy.STRICT,
        original_goal: str = "",
    ) -> AsyncIterator["WardenSession"]:
        payload = await self.create_session(agent_id, tenant_id, policy, original_goal)
        session = WardenSession(
            warden=self,
            session_id=UUID(payload["id"]),
            agent_id=agent_id,
        )
        try:
            yield session
        finally:
            await session.close()

    async def protect(self, fn, *, policy: Policy = Policy.STRICT, agent_id: str = "agent", tenant_id: UUID | None = None, original_goal: str = ""):
        tenant = tenant_id or uuid4()

        async def wrapped(*args, **kwargs):
            async with self.session(agent_id=agent_id, tenant_id=tenant, policy=policy, original_goal=original_goal):
                return await fn(*args, **kwargs)

        return wrapped


@dataclass
class WardenSession:
    warden: Warden
    session_id: UUID
    agent_id: str

    async def ingest(self, content: str, source_uri: str, source_type: str, produced_by_agent: str | None = None) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.warden.base_url, headers=self.warden._headers(), timeout=10.0) as client:
            res = await client.post(
                "/v1/ingest",
                json={
                    "session_id": str(self.session_id),
                    "content": content,
                    "source_uri": source_uri,
                    "source_type": source_type,
                    "raw": content,
                    "produced_by_agent": produced_by_agent,
                },
            )
            res.raise_for_status()
            return res.json()

    async def pre_commit_tool_call(
        self,
        *,
        intent: str,
        tool_id: str,
        arguments: dict[str, Any],
        source_taint_ids: list[str],
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.warden.base_url, headers=self.warden._headers(), timeout=10.0) as client:
            res = await client.post(
                "/v1/tool-calls/pre-commit",
                json={
                    "session_id": str(self.session_id),
                    "intent": intent,
                    "invocation_id": str(uuid4()),
                    "tool_id": tool_id,
                    "arguments": arguments,
                    "source_trace": {
                        "trace_id": str(uuid4()),
                        "source_taint_ids": source_taint_ids,
                        "notes": "sdk-pre-commit",
                    },
                },
            )
            res.raise_for_status()
            return res.json()

    async def gate_memory_write(self, key: str, value: str, source_taint_ids: list[str]) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.warden.base_url, headers=self.warden._headers(), timeout=10.0) as client:
            res = await client.post(
                "/v1/memory/gate-write",
                json={
                    "session_id": str(self.session_id),
                    "key": key,
                    "value": value,
                    "metadata": {},
                    "trace": {
                        "trace_id": str(uuid4()),
                        "source_taint_ids": source_taint_ids,
                        "notes": "sdk-memory-write",
                    },
                },
            )
            res.raise_for_status()
            return res.json()

    async def close(self) -> None:
        async with httpx.AsyncClient(base_url=self.warden.base_url, headers=self.warden._headers(), timeout=10.0) as client:
            await client.delete(f"/v1/sessions/{self.session_id}")
