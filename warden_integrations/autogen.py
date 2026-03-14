from __future__ import annotations

import inspect
from typing import Any, Awaitable, Callable

from warden_sdk.client import WardenSession

try:
    from autogen import ConversableAgent
except Exception:  # pragma: no cover
    ConversableAgent = None  # type: ignore[misc, assignment]


class WardenAutoGenBlocked(RuntimeError):
    pass


class WardenAutoGenWrapper:
    """AutoGen agent wrapper that enforces Warden pre-commit before function execution."""

    def __init__(
        self,
        session: WardenSession,
        source_taint_ids_provider: Callable[[], list[str]],
        enabled: bool = True,
    ) -> None:
        self.session = session
        self.source_taint_ids_provider = source_taint_ids_provider
        self.enabled = enabled

    def wrap_function(
        self,
        func: Callable[..., Any] | Callable[..., Awaitable[Any]],
        tool_name: str | None = None,
    ) -> Callable[..., Any]:
        """Wrap a function to pre-commit through Warden before execution."""
        func_name = tool_name or func.__name__

        async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
            if not self.enabled:
                if inspect.iscoroutinefunction(func):
                    return await func(*args, **kwargs)
                return func(*args, **kwargs)

            arguments = {"args": args, "kwargs": kwargs}
            check = await self.session.pre_commit_tool_call(
                intent=func_name,
                tool_id=func_name,
                arguments=arguments,
                source_taint_ids=self.source_taint_ids_provider(),
            )

            if check.get("verdict") != "ALLOW":
                raise WardenAutoGenBlocked(f"AutoGen function blocked: {func_name}")

            if inspect.iscoroutinefunction(func):
                return await func(*args, **kwargs)
            return func(*args, **kwargs)

        def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            import asyncio

            try:
                loop = asyncio.get_running_loop()
                return loop.create_task(_async_wrapper(*args, **kwargs))
            except RuntimeError:
                return asyncio.run(_async_wrapper(*args, **kwargs))

        if inspect.iscoroutinefunction(func):
            return _async_wrapper
        return _sync_wrapper

    def wrap_agent(self, agent: Any) -> Any:
        """Wrap an AutoGen agent to intercept all function calls."""
        if ConversableAgent is None:
            raise ImportError("autogen package not installed")

        if not isinstance(agent, ConversableAgent):
            raise TypeError(f"Expected ConversableAgent, got {type(agent)}")

        original_register = agent.register_for_execution

        def wrapped_register(name: str | None = None) -> Callable:
            def decorator(func: Callable) -> Callable:
                wrapped_func = self.wrap_function(func, name)
                return original_register(name)(wrapped_func)

            return decorator

        agent.register_for_execution = wrapped_register
        return agent

    async def gate_memory_write(self, key: str, value: str) -> dict[str, Any]:
        """Gate memory write operations through Warden."""
        return await self.session.gate_memory_write(
            key=key,
            value=value,
            source_taint_ids=self.source_taint_ids_provider(),
        )
