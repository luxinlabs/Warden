from __future__ import annotations

import asyncio
from typing import Any, Callable
from uuid import uuid4

from warden_sdk.client import WardenSession

try:
    from langchain_core.callbacks.base import BaseCallbackHandler
except Exception:  # pragma: no cover
    class BaseCallbackHandler:  # type: ignore[no-redef]
        pass


class WardenLangChainBlocked(RuntimeError):
    pass


class WardenLangChainCallbackHandler(BaseCallbackHandler):
    """Real LangChain callback wrapper that pre-commits tool calls through Warden."""

    def __init__(
        self,
        session: WardenSession,
        source_taint_ids_provider: Callable[[], list[str]],
        enabled: bool = True,
    ) -> None:
        self.session = session
        self.source_taint_ids_provider = source_taint_ids_provider
        self.enabled = enabled

    async def _pre_commit(self, tool_name: str, tool_input: Any) -> None:
        if not self.enabled:
            return
        source_taint_ids = self.source_taint_ids_provider()
        result = await self.session.pre_commit_tool_call(
            intent=tool_name,
            tool_id=tool_name,
            arguments={"input": tool_input},
            source_taint_ids=source_taint_ids,
        )
        if result.get("verdict") != "ALLOW":
            raise WardenLangChainBlocked(f"blocked tool call: {tool_name}")

    async def aon_tool_start(self, serialized: dict[str, Any], input_str: str, **kwargs: Any) -> None:
        tool_name = serialized.get("name") or serialized.get("id") or "unknown_tool"
        await self._pre_commit(tool_name, input_str)

    def on_tool_start(self, serialized: dict[str, Any], input_str: str, **kwargs: Any) -> None:
        tool_name = serialized.get("name") or serialized.get("id") or "unknown_tool"
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self._pre_commit(tool_name, input_str))
        except RuntimeError:
            asyncio.run(self._pre_commit(tool_name, input_str))

    async def record_memory_write(self, key: str, value: str) -> dict[str, Any]:
        return await self.session.gate_memory_write(
            key=key,
            value=value,
            source_taint_ids=self.source_taint_ids_provider(),
        )
