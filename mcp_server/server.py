#!/usr/bin/env python3
"""
Warden MCP Server for ChatGPT Integration

This MCP server exposes Warden's zero-trust security capabilities
to ChatGPT and other MCP-compatible clients.
"""

import asyncio
import json
import os
from typing import Any
from uuid import uuid4

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

from warden_sdk.client import WardenClient

# Initialize Warden client
WARDEN_BASE_URL = os.getenv("WARDEN_BASE_URL", "http://127.0.0.1:8000")
warden_client = WardenClient(base_url=WARDEN_BASE_URL)

# Global session state
current_session = None
session_taint_ids = []

# Create MCP server
app = Server("warden-security")


@app.list_tools()
async def list_tools() -> list[Tool]:
    """List available Warden security tools."""
    return [
        Tool(
            name="warden_create_session",
            description="Create a new Warden security session to track and protect AI operations",
            inputSchema={
                "type": "object",
                "properties": {
                    "agent_id": {
                        "type": "string",
                        "description": "Identifier for the AI agent (e.g., 'chatgpt-assistant')",
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["STRICT", "BALANCED", "AUDIT_ONLY"],
                        "description": "Security policy level",
                        "default": "BALANCED",
                    },
                    "goal": {
                        "type": "string",
                        "description": "Original user goal/request for intent matching",
                    },
                },
                "required": ["agent_id", "goal"],
            },
        ),
        Tool(
            name="warden_ingest_data",
            description="Ingest and taint-tag external data before processing",
            inputSchema={
                "type": "object",
                "properties": {
                    "content": {
                        "type": "string",
                        "description": "Data content to ingest",
                    },
                    "source": {
                        "type": "string",
                        "description": "Source URI (e.g., 'user_input', 'external_api', 'database')",
                    },
                    "taint_level": {
                        "type": "string",
                        "enum": ["TRUSTED", "TAINTED", "DANGEROUS"],
                        "description": "Trust level of the data source",
                        "default": "TAINTED",
                    },
                },
                "required": ["content", "source"],
            },
        ),
        Tool(
            name="warden_check_tool_call",
            description="Pre-commit security check before executing any tool/function",
            inputSchema={
                "type": "object",
                "properties": {
                    "tool_name": {
                        "type": "string",
                        "description": "Name of the tool/function to execute",
                    },
                    "arguments": {
                        "type": "object",
                        "description": "Arguments to pass to the tool",
                    },
                },
                "required": ["tool_name", "arguments"],
            },
        ),
        Tool(
            name="warden_gate_memory_write",
            description="Validate memory write operation against security policy",
            inputSchema={
                "type": "object",
                "properties": {
                    "key": {
                        "type": "string",
                        "description": "Memory key",
                    },
                    "value": {
                        "type": "string",
                        "description": "Memory value to write",
                    },
                },
                "required": ["key", "value"],
            },
        ),
        Tool(
            name="warden_get_ledger",
            description="Retrieve provenance ledger for audit trail",
            inputSchema={
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of entries to return",
                        "default": 50,
                    },
                },
            },
        ),
        Tool(
            name="warden_get_alerts",
            description="Get security alerts from current session",
            inputSchema={
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        "description": "Filter by severity level",
                    },
                },
            },
        ),
        Tool(
            name="warden_end_session",
            description="End the current Warden security session",
            inputSchema={
                "type": "object",
                "properties": {},
            },
        ),
    ]


@app.call_tool()
async def call_tool(name: str, arguments: Any) -> list[TextContent]:
    """Handle tool calls from ChatGPT."""
    global current_session, session_taint_ids

    try:
        if name == "warden_create_session":
            agent_id = arguments.get("agent_id", "chatgpt-assistant")
            policy = arguments.get("policy", "BALANCED")
            goal = arguments.get("goal", "")
            
            # Create new session
            current_session = await warden_client.create_session(
                agent_id=agent_id,
                tenant_id=str(uuid4()),
                policy=policy,
                original_goal=goal,
            )
            session_taint_ids = []
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "session_id": current_session.session_id,
                        "policy": policy,
                        "message": f"✓ Warden security session created with {policy} policy",
                    }, indent=2),
                )
            ]

        if not current_session:
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "error",
                        "message": "No active Warden session. Create one first with warden_create_session",
                    }, indent=2),
                )
            ]

        if name == "warden_ingest_data":
            content = arguments["content"]
            source = arguments["source"]
            taint_level = arguments.get("taint_level", "TAINTED")
            
            result = await current_session.ingest(
                artifact_id=f"artifact_{hash(content)}",
                content=content,
                source_uri=source,
                taint_level=taint_level,
            )
            session_taint_ids.append(result["taint_id"])
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "taint_id": result["taint_id"],
                        "taint_level": taint_level,
                        "message": f"✓ Data ingested and tagged as {taint_level}",
                    }, indent=2),
                )
            ]

        elif name == "warden_check_tool_call":
            tool_name = arguments["tool_name"]
            tool_args = arguments.get("arguments", {})
            
            result = await current_session.pre_commit_tool_call(
                intent=tool_name,
                tool_id=tool_name,
                arguments=tool_args,
                source_taint_ids=session_taint_ids,
            )
            
            verdict = result.get("verdict", "UNKNOWN")
            allowed = verdict == "ALLOW"
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "verdict": verdict,
                        "allowed": allowed,
                        "tool_name": tool_name,
                        "message": f"{'✓ ALLOWED' if allowed else '✗ BLOCKED'}: {tool_name}",
                        "reason": result.get("reason", ""),
                    }, indent=2),
                )
            ]

        elif name == "warden_gate_memory_write":
            key = arguments["key"]
            value = arguments["value"]
            
            result = await current_session.gate_memory_write(
                key=key,
                value=value,
                source_taint_ids=session_taint_ids,
            )
            
            decision = result.get("decision", "UNKNOWN")
            allowed = decision == "ALLOW"
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "decision": decision,
                        "allowed": allowed,
                        "message": f"{'✓ ALLOWED' if allowed else '✗ BLOCKED'}: memory write to '{key}'",
                        "provenance": result.get("provenance", ""),
                    }, indent=2),
                )
            ]

        elif name == "warden_get_ledger":
            limit = arguments.get("limit", 50)
            
            # Get ledger via API
            import httpx
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{WARDEN_BASE_URL}/v1/ledger/{current_session.session_id}"
                )
                ledger = response.json()
            
            entries = ledger[:limit] if isinstance(ledger, list) else []
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "entries": entries,
                        "count": len(entries),
                        "message": f"✓ Retrieved {len(entries)} ledger entries",
                    }, indent=2),
                )
            ]

        elif name == "warden_get_alerts":
            severity = arguments.get("severity")
            
            # Get alerts via API
            import httpx
            async with httpx.AsyncClient() as client:
                response = await client.get(f"{WARDEN_BASE_URL}/v1/alerts")
                all_alerts = response.json()
            
            # Filter by session and severity
            alerts = [
                a for a in all_alerts
                if a.get("session_id") == current_session.session_id
                and (not severity or a.get("severity") == severity)
            ]
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "alerts": alerts,
                        "count": len(alerts),
                        "message": f"✓ Retrieved {len(alerts)} alerts",
                    }, indent=2),
                )
            ]

        elif name == "warden_end_session":
            session_id = current_session.session_id
            await current_session.end()
            current_session = None
            session_taint_ids = []
            
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "success",
                        "message": f"✓ Session {session_id} ended",
                    }, indent=2),
                )
            ]

        else:
            return [
                TextContent(
                    type="text",
                    text=json.dumps({
                        "status": "error",
                        "message": f"Unknown tool: {name}",
                    }, indent=2),
                )
            ]

    except Exception as e:
        return [
            TextContent(
                type="text",
                text=json.dumps({
                    "status": "error",
                    "message": str(e),
                    "tool": name,
                }, indent=2),
            )
        ]


async def main():
    """Run the MCP server."""
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
