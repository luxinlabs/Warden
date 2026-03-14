"""
Example: Using Warden with MCP (Model Context Protocol).

This demonstrates how to wrap MCP tool execution with Warden's
security firewall to prevent tainted context from triggering
dangerous operations.
"""

import asyncio
from uuid import uuid4

from warden_integrations import WardenMCPGateway
from warden_sdk.client import WardenClient


async def read_file(path: str) -> str:
    """MCP tool: Read a file from the filesystem."""
    return f"Contents of {path}: [file data]"


async def write_file(path: str, content: str) -> str:
    """MCP tool: Write content to a file."""
    return f"Written to {path}"


async def main():
    # Initialize Warden client
    client = WardenClient(base_url="http://127.0.0.1:8000")
    
    # Create a session with BALANCED policy
    async with client.session(
        agent_id="mcp-agent",
        tenant_id=str(uuid4()),
        policy="BALANCED",
        original_goal="Process user documents",
    ) as session:
        print(f"✓ Created Warden session: {session.session_id}")
        
        # Track taint IDs
        taint_ids = []
        
        # Ingest trusted internal path
        trusted = await session.ingest(
            artifact_id="internal-doc",
            content="/app/data/report.txt",
            source_uri="internal://file-system",
            taint_level="TRUSTED",
        )
        taint_ids.append(trusted["taint_id"])
        print(f"✓ Ingested trusted file path")
        
        # Ingest tainted user-provided path
        tainted = await session.ingest(
            artifact_id="user-path",
            content="/etc/passwd",
            source_uri="external://user-input",
            taint_level="TAINTED",
        )
        taint_ids.append(tainted["taint_id"])
        print(f"✓ Ingested tainted user path")
        
        # Create Warden MCP gateway
        mcp_gateway = WardenMCPGateway(
            session=session,
            source_taint_ids_provider=lambda: taint_ids,
        )
        
        print("\n--- Testing MCP Tool Calls ---")
        
        # This should ALLOW (trusted internal path)
        try:
            result = await mcp_gateway.call_tool(
                "read_file",
                {"path": "/app/data/report.txt"},
                read_file,
            )
            print(f"✓ ALLOWED: {result}")
        except Exception as e:
            print(f"✗ BLOCKED: {e}")
        
        # This should BLOCK (tainted path attempting to read sensitive file)
        try:
            result = await mcp_gateway.call_tool(
                "read_file",
                {"path": "/etc/passwd"},
                read_file,
            )
            print(f"✓ ALLOWED: {result}")
        except Exception as e:
            print(f"✗ BLOCKED: {e}")
        
        # Test memory write
        print("\n--- Testing Memory Writes ---")
        
        try:
            result = await mcp_gateway.write_memory(
                "processed_files",
                "report.txt",
            )
            print(f"✓ Memory write allowed: {result['decision']}")
        except Exception as e:
            print(f"✗ Memory write blocked: {e}")


if __name__ == "__main__":
    print("🛡️  Warden + MCP Integration Example\n")
    asyncio.run(main())
