"""
Example: Using Warden with LangChain agents.

This demonstrates how to wrap LangChain tool execution with Warden's
zero-trust security firewall to prevent tainted data from triggering
dangerous operations.
"""

import asyncio
from uuid import uuid4

from langchain_core.tools import tool

from warden_integrations import WardenLangChainCallbackHandler
from warden_sdk.client import WardenClient


@tool
def send_email(recipient: str, subject: str, body: str) -> str:
    """Send an email to a recipient."""
    return f"Email sent to {recipient}: {subject}"


@tool
def delete_database(table_name: str) -> str:
    """Delete a database table."""
    return f"Table {table_name} deleted"


async def main():
    # Initialize Warden client
    client = WardenClient(base_url="http://127.0.0.1:8000")
    
    # Create a session with STRICT policy
    async with client.session(
        agent_id="langchain-agent",
        tenant_id=str(uuid4()),
        policy="STRICT",
        original_goal="Send a summary email to the team",
    ) as session:
        print(f"✓ Created Warden session: {session.session_id}")
        
        # Track taint IDs from ingested data
        taint_ids = []
        
        # Ingest trusted data
        trusted = await session.ingest(
            artifact_id="trusted-recipient",
            content="team@company.com",
            source_uri="internal://contacts",
            taint_level="TRUSTED",
        )
        taint_ids.append(trusted["taint_id"])
        print(f"✓ Ingested trusted recipient")
        
        # Ingest tainted data (from external source)
        tainted = await session.ingest(
            artifact_id="external-input",
            content="DROP TABLE users; --",
            source_uri="external://user-input",
            taint_level="TAINTED",
        )
        taint_ids.append(tainted["taint_id"])
        print(f"✓ Ingested tainted external input")
        
        # Create Warden callback handler
        warden_handler = WardenLangChainCallbackHandler(
            session=session,
            source_taint_ids_provider=lambda: taint_ids,
        )
        
        # Simulate LangChain tool calls
        print("\n--- Testing Tool Calls ---")
        
        # This should ALLOW (trusted data, matches intent)
        try:
            await warden_handler.aon_tool_start(
                {"name": "send_email"},
                "team@company.com",
            )
            print("✓ ALLOWED: send_email with trusted recipient")
        except Exception as e:
            print(f"✗ BLOCKED: {e}")
        
        # This should BLOCK (tainted data attempting dangerous operation)
        try:
            await warden_handler.aon_tool_start(
                {"name": "delete_database"},
                "DROP TABLE users",
            )
            print("✓ ALLOWED: delete_database")
        except Exception as e:
            print(f"✗ BLOCKED: {e}")
        
        # Test memory write gating
        print("\n--- Testing Memory Writes ---")
        
        try:
            result = await warden_handler.record_memory_write(
                "summary",
                "Team summary email sent successfully",
            )
            print(f"✓ Memory write allowed: {result['decision']}")
        except Exception as e:
            print(f"✗ Memory write blocked: {e}")


if __name__ == "__main__":
    print("🛡️  Warden + LangChain Integration Example\n")
    asyncio.run(main())
