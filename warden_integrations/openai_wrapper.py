from __future__ import annotations

import json
from typing import Any

from warden_sdk.client import WardenSession

try:
    from openai import AsyncOpenAI, OpenAI
except Exception:  # pragma: no cover
    OpenAI = None  # type: ignore[misc, assignment]
    AsyncOpenAI = None  # type: ignore[misc, assignment]


class WardenOpenAIBlocked(RuntimeError):
    pass


class WardenOpenAIWrapper:
    """OpenAI API wrapper that enforces Warden pre-commit for function calls."""

    def __init__(
        self,
        session: WardenSession,
        source_taint_ids_provider: callable,
        api_key: str | None = None,
        enabled: bool = True,
    ) -> None:
        self.session = session
        self.source_taint_ids_provider = source_taint_ids_provider
        self.enabled = enabled

        if OpenAI is None:
            raise ImportError("openai package not installed. Install with: pip install openai")

        self.client = OpenAI(api_key=api_key)
        self.async_client = AsyncOpenAI(api_key=api_key)

    async def _check_function_call(self, function_name: str, arguments: dict[str, Any]) -> None:
        """Pre-commit function call through Warden."""
        if not self.enabled:
            return

        check = await self.session.pre_commit_tool_call(
            intent=function_name,
            tool_id=function_name,
            arguments=arguments,
            source_taint_ids=self.source_taint_ids_provider(),
        )

        if check.get("verdict") != "ALLOW":
            raise WardenOpenAIBlocked(f"OpenAI function call blocked: {function_name}")

    async def chat_completion(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Create a chat completion with Warden pre-commit for function calls."""
        response = await self.async_client.chat.completions.create(
            messages=messages,
            tools=tools,
            **kwargs,
        )

        if response.choices[0].message.tool_calls:
            for tool_call in response.choices[0].message.tool_calls:
                function_name = tool_call.function.name
                arguments = json.loads(tool_call.function.arguments)
                await self._check_function_call(function_name, arguments)

        return response

    def chat_completion_sync(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Synchronous chat completion with Warden pre-commit."""
        import asyncio

        return asyncio.run(self.chat_completion(messages, tools, **kwargs))

    async def ingest_user_message(self, content: str, source_uri: str = "user_input") -> str:
        """Ingest user message and return taint ID."""
        result = await self.session.ingest(
            artifact_id=f"msg_{hash(content)}",
            content=content,
            source_uri=source_uri,
            taint_level="TAINTED",
        )
        return result["taint_id"]

    async def gate_assistant_memory(self, key: str, value: str) -> dict[str, Any]:
        """Gate assistant memory writes through Warden."""
        return await self.session.gate_memory_write(
            key=key,
            value=value,
            source_taint_ids=self.source_taint_ids_provider(),
        )
