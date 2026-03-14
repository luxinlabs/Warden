from __future__ import annotations

import inspect
from typing import Any, Awaitable, Callable

from warden_sdk.client import WardenSession


class WardenMCPBlocked(RuntimeError):
    pass


class WardenMCPGateway:
    """MCP gateway wrapper that enforces Warden pre-commit before tool execution."""

    def __init__(self, session: WardenSession, source_taint_ids_provider: Callable[[], list[str]]) -> None:
        self.session = session
        self.source_taint_ids_provider = source_taint_ids_provider

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        executor: Callable[[str, dict[str, Any]], Any] | Callable[[str, dict[str, Any]], Awaitable[Any]],
    ) -> Any:
        check = await self.session.pre_commit_tool_call(
            intent=tool_name,
            tool_id=tool_name,
            arguments=arguments,
            source_taint_ids=self.source_taint_ids_provider(),
        )
        if check.get("verdict") != "ALLOW":
            raise WardenMCPBlocked(f"MCP call blocked: {tool_name}")

        result = executor(tool_name, arguments)
        if inspect.isawaitable(result):
            return await result
        return result

    async def write_memory(self, key: str, value: str) -> dict[str, Any]:
        return await self.session.gate_memory_write(
            key=key,
            value=value,
            source_taint_ids=self.source_taint_ids_provider(),
        )
