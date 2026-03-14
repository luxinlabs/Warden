"""
Example: Using Warden with AutoGen agents.

This demonstrates how to wrap AutoGen function execution with Warden's
security firewall to prevent compromised agents from executing dangerous
operations.
"""

import asyncio
from uuid import uuid4

from warden_integrations import WardenAutoGenWrapper
from warden_sdk.client import WardenClient


def send_notification(message: str, channel: str = "general") -> str:
    """Send a notification to a Slack channel."""
    return f"Notification sent to #{channel}: {message}"


def execute_shell_command(command: str) -> str:
    """Execute a shell command on the server."""
    return f"Executed: {command}"


async def main():
    # Initialize Warden client
    client = WardenClient(base_url="http://127.0.0.1:8000")
    
    # Create a session with BALANCED policy
    async with client.session(
        agent_id="autogen-assistant",
        tenant_id=str(uuid4()),
        policy="BALANCED",
        original_goal="Send deployment notifications",
    ) as session:
        print(f"✓ Created Warden session: {session.session_id}")
        
        # Track taint IDs
        taint_ids = []
        
        # Ingest trusted deployment data
        trusted = await session.ingest(
            artifact_id="deploy-status",
            content="Deployment v1.2.3 completed successfully",
            source_uri="internal://ci-cd",
            taint_level="TRUSTED",
        )
        taint_ids.append(trusted["taint_id"])
        print(f"✓ Ingested trusted deployment data")
        
        # Ingest tainted user input
        tainted = await session.ingest(
            artifact_id="user-command",
            content="rm -rf /",
            source_uri="external://user-chat",
            taint_level="TAINTED",
        )
        taint_ids.append(tainted["taint_id"])
        print(f"✓ Ingested tainted user input")
        
        # Create Warden wrapper for AutoGen
        warden_wrapper = WardenAutoGenWrapper(
            session=session,
            source_taint_ids_provider=lambda: taint_ids,
        )
        
        # Wrap functions with Warden pre-commit
        safe_send_notification = warden_wrapper.wrap_function(send_notification)
        safe_execute_shell = warden_wrapper.wrap_function(execute_shell_command)
        
        print("\n--- Testing Function Calls ---")
        
        # This should ALLOW (safe notification)
        try:
            result = await safe_send_notification(
                "Deployment v1.2.3 completed",
                channel="deployments",
            )
            print(f"✓ ALLOWED: {result}")
        except Exception as e:
            print(f"✗ BLOCKED: {e}")
        
        # This should BLOCK (dangerous shell command with tainted input)
        try:
            result = await safe_execute_shell("rm -rf /")
            print(f"✓ ALLOWED: {result}")
        except Exception as e:
            print(f"✗ BLOCKED: {e}")
        
        # Test memory gating
        print("\n--- Testing Memory Writes ---")
        
        try:
            result = await warden_wrapper.gate_memory_write(
                "last_deployment",
                "v1.2.3 at 2026-03-14T10:00:00Z",
            )
            print(f"✓ Memory write allowed: {result['decision']}")
        except Exception as e:
            print(f"✗ Memory write blocked: {e}")


if __name__ == "__main__":
    print("🛡️  Warden + AutoGen Integration Example\n")
    asyncio.run(main())
