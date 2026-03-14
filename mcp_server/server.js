/**
 * Warden MCP Server (HTTP-based, Node.js)
 * 
 * Alternative to the stdio-based Python server.
 * Exposes Warden security tools via HTTP endpoint for MCP clients.
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import express from "express";
import fetch from "node-fetch";

const WARDEN_BASE_URL = process.env.WARDEN_BASE_URL || "http://127.0.0.1:8000";
const PORT = process.env.MCP_PORT || 3000;

// Global session state
let currentSession = null;
let sessionTaintIds = [];

// Create MCP server
const server = new Server(
  {
    name: "warden-security",
    version: "1.0.0",
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

// Helper function to call Warden API
async function wardenAPI(endpoint, method = "GET", body = null) {
  const options = {
    method,
    headers: { "Content-Type": "application/json" },
  };
  
  if (body) {
    options.body = JSON.stringify(body);
  }
  
  const response = await fetch(`${WARDEN_BASE_URL}${endpoint}`, options);
  
  if (!response.ok) {
    const error = await response.text();
    throw new Error(`Warden API error: ${response.status} ${error}`);
  }
  
  return response.json();
}

// Tool: List available tools
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      {
        name: "warden_create_session",
        description: "Create a new Warden security session to track and protect AI operations",
        inputSchema: {
          type: "object",
          properties: {
            agent_id: {
              type: "string",
              description: "Identifier for the AI agent (e.g., 'chatgpt-assistant')",
            },
            policy: {
              type: "string",
              enum: ["STRICT", "BALANCED", "AUDIT_ONLY"],
              description: "Security policy level",
              default: "BALANCED",
            },
            goal: {
              type: "string",
              description: "Original user goal/request for intent matching",
            },
          },
          required: ["agent_id", "goal"],
        },
      },
      {
        name: "warden_ingest_data",
        description: "Ingest and taint-tag external data before processing",
        inputSchema: {
          type: "object",
          properties: {
            content: {
              type: "string",
              description: "Data content to ingest",
            },
            source: {
              type: "string",
              description: "Source URI (e.g., 'user_input', 'external_api')",
            },
            taint_level: {
              type: "string",
              enum: ["TRUSTED", "TAINTED", "DANGEROUS"],
              description: "Trust level of the data source",
              default: "TAINTED",
            },
          },
          required: ["content", "source"],
        },
      },
      {
        name: "warden_check_tool_call",
        description: "Pre-commit security check before executing any tool/function",
        inputSchema: {
          type: "object",
          properties: {
            tool_name: {
              type: "string",
              description: "Name of the tool/function to execute",
            },
            arguments: {
              type: "object",
              description: "Arguments to pass to the tool",
            },
          },
          required: ["tool_name", "arguments"],
        },
      },
      {
        name: "warden_gate_memory_write",
        description: "Validate memory write operation against security policy",
        inputSchema: {
          type: "object",
          properties: {
            key: {
              type: "string",
              description: "Memory key",
            },
            value: {
              type: "string",
              description: "Memory value to write",
            },
          },
          required: ["key", "value"],
        },
      },
      {
        name: "warden_get_ledger",
        description: "Retrieve provenance ledger for audit trail",
        inputSchema: {
          type: "object",
          properties: {
            limit: {
              type: "number",
              description: "Maximum number of entries to return",
              default: 50,
            },
          },
        },
      },
      {
        name: "warden_get_alerts",
        description: "Get security alerts from current session",
        inputSchema: {
          type: "object",
          properties: {
            severity: {
              type: "string",
              enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
              description: "Filter by severity level",
            },
          },
        },
      },
      {
        name: "warden_end_session",
        description: "End the current Warden security session",
        inputSchema: {
          type: "object",
          properties: {},
        },
      },
    ],
  };
});

// Tool call handler
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  try {
    if (name === "warden_create_session") {
      const { agent_id, policy = "BALANCED", goal } = args;
      
      const session = await wardenAPI("/v1/sessions", "POST", {
        agent_id,
        tenant_id: `tenant-${Date.now()}`,
        policy,
        original_goal: goal,
      });
      
      currentSession = session;
      sessionTaintIds = [];
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              session_id: session.session_id,
              policy,
              message: `✓ Warden security session created with ${policy} policy`,
            }, null, 2),
          },
        ],
      };
    }

    if (!currentSession) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "error",
              message: "No active Warden session. Create one first with warden_create_session",
            }, null, 2),
          },
        ],
      };
    }

    if (name === "warden_ingest_data") {
      const { content, source, taint_level = "TAINTED" } = args;
      
      const result = await wardenAPI("/v1/ingest", "POST", {
        session_id: currentSession.session_id,
        artifact_id: `artifact_${Date.now()}`,
        content,
        source_uri: source,
        taint_level,
      });
      
      sessionTaintIds.push(result.taint_id);
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              taint_id: result.taint_id,
              taint_level,
              message: `✓ Data ingested and tagged as ${taint_level}`,
            }, null, 2),
          },
        ],
      };
    }

    if (name === "warden_check_tool_call") {
      const { tool_name, arguments: toolArgs } = args;
      
      const result = await wardenAPI("/v1/tool-calls/pre-commit", "POST", {
        session_id: currentSession.session_id,
        intent: tool_name,
        tool_id: tool_name,
        arguments: toolArgs,
        source_taint_ids: sessionTaintIds,
      });
      
      const verdict = result.verdict || "UNKNOWN";
      const allowed = verdict === "ALLOW";
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              verdict,
              allowed,
              tool_name,
              message: `${allowed ? '✓ ALLOWED' : '✗ BLOCKED'}: ${tool_name}`,
              reason: result.reason || "",
            }, null, 2),
          },
        ],
      };
    }

    if (name === "warden_gate_memory_write") {
      const { key, value } = args;
      
      const result = await wardenAPI("/v1/memory/gate-write", "POST", {
        session_id: currentSession.session_id,
        key,
        value,
        source_taint_ids: sessionTaintIds,
      });
      
      const decision = result.decision || "UNKNOWN";
      const allowed = decision === "ALLOW";
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              decision,
              allowed,
              message: `${allowed ? '✓ ALLOWED' : '✗ BLOCKED'}: memory write to '${key}'`,
              provenance: result.provenance || "",
            }, null, 2),
          },
        ],
      };
    }

    if (name === "warden_get_ledger") {
      const { limit = 50 } = args;
      
      const ledger = await wardenAPI(`/v1/ledger/${currentSession.session_id}`);
      const entries = ledger.slice(0, limit);
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              entries,
              count: entries.length,
              message: `✓ Retrieved ${entries.length} ledger entries`,
            }, null, 2),
          },
        ],
      };
    }

    if (name === "warden_get_alerts") {
      const { severity } = args;
      
      const allAlerts = await wardenAPI("/v1/alerts");
      const alerts = allAlerts.filter(
        (a) =>
          a.session_id === currentSession.session_id &&
          (!severity || a.severity === severity)
      );
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              alerts,
              count: alerts.length,
              message: `✓ Retrieved ${alerts.length} alerts`,
            }, null, 2),
          },
        ],
      };
    }

    if (name === "warden_end_session") {
      const sessionId = currentSession.session_id;
      await wardenAPI(`/v1/sessions/${sessionId}`, "DELETE");
      currentSession = null;
      sessionTaintIds = [];
      
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "success",
              message: `✓ Session ${sessionId} ended`,
            }, null, 2),
          },
        ],
      };
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            status: "error",
            message: `Unknown tool: ${name}`,
          }, null, 2),
        },
      ],
    };
  } catch (error) {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            status: "error",
            message: error.message,
            tool: name,
          }, null, 2),
        },
      ],
    };
  }
});

// Option 1: Run as stdio server (for ChatGPT Desktop)
async function runStdio() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Warden MCP Server running on stdio");
}

// Option 2: Run as HTTP server (for web clients)
function runHTTP() {
  const app = express();
  app.use(express.json());
  
  // Health check
  app.get("/health", (req, res) => {
    res.json({ status: "ok", server: "warden-mcp" });
  });
  
  // MCP endpoint - manually handle JSON-RPC
  app.post("/mcp", async (req, res) => {
    try {
      const { jsonrpc, id, method, params } = req.body;
      
      if (jsonrpc !== "2.0") {
        return res.json({
          jsonrpc: "2.0",
          id,
          error: { code: -32600, message: "Invalid Request" },
        });
      }
      
      let result;
      
      if (method === "tools/list") {
        // List tools
        result = {
          tools: [
            {
              name: "warden_create_session",
              description: "Create a new Warden security session to track and protect AI operations",
              inputSchema: {
                type: "object",
                properties: {
                  agent_id: { type: "string", description: "Identifier for the AI agent" },
                  policy: { type: "string", enum: ["STRICT", "BALANCED", "AUDIT_ONLY"], default: "BALANCED" },
                  goal: { type: "string", description: "Original user goal/request" },
                },
                required: ["agent_id", "goal"],
              },
            },
            {
              name: "warden_ingest_data",
              description: "Ingest and taint-tag external data before processing",
              inputSchema: {
                type: "object",
                properties: {
                  content: { type: "string" },
                  source: { type: "string" },
                  taint_level: { type: "string", enum: ["TRUSTED", "TAINTED", "DANGEROUS"], default: "TAINTED" },
                },
                required: ["content", "source"],
              },
            },
            {
              name: "warden_check_tool_call",
              description: "Pre-commit security check before executing any tool/function",
              inputSchema: {
                type: "object",
                properties: {
                  tool_name: { type: "string" },
                  arguments: { type: "object" },
                },
                required: ["tool_name", "arguments"],
              },
            },
            {
              name: "warden_gate_memory_write",
              description: "Validate memory write operation against security policy",
              inputSchema: {
                type: "object",
                properties: {
                  key: { type: "string" },
                  value: { type: "string" },
                },
                required: ["key", "value"],
              },
            },
            {
              name: "warden_get_ledger",
              description: "Retrieve provenance ledger for audit trail",
              inputSchema: {
                type: "object",
                properties: {
                  limit: { type: "number", default: 50 },
                },
              },
            },
            {
              name: "warden_get_alerts",
              description: "Get security alerts from current session",
              inputSchema: {
                type: "object",
                properties: {
                  severity: { type: "string", enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
                },
              },
            },
            {
              name: "warden_end_session",
              description: "End the current Warden security session",
              inputSchema: { type: "object", properties: {} },
            },
          ],
        };
      } else if (method === "tools/call") {
        // Call tool
        const { name, arguments: args } = params;
        
        if (name === "warden_create_session") {
          const { agent_id, policy = "BALANCED", goal } = args;
          const session = await wardenAPI("/v1/sessions", "POST", {
            agent_id,
            tenant_id: `tenant-${Date.now()}`,
            policy,
            original_goal: goal,
          });
          currentSession = session;
          sessionTaintIds = [];
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "success",
                session_id: session.session_id,
                policy,
                message: `✓ Warden security session created with ${policy} policy`,
              }, null, 2),
            }],
          };
        } else if (!currentSession) {
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "error",
                message: "No active Warden session. Create one first with warden_create_session",
              }, null, 2),
            }],
          };
        } else if (name === "warden_ingest_data") {
          const { content, source, taint_level = "TAINTED" } = args;
          const ingestResult = await wardenAPI("/v1/ingest", "POST", {
            session_id: currentSession.session_id,
            artifact_id: `artifact_${Date.now()}`,
            content,
            source_uri: source,
            taint_level,
          });
          sessionTaintIds.push(ingestResult.taint_id);
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "success",
                taint_id: ingestResult.taint_id,
                taint_level,
                message: `✓ Data ingested and tagged as ${taint_level}`,
              }, null, 2),
            }],
          };
        } else if (name === "warden_check_tool_call") {
          const { tool_name, arguments: toolArgs } = args;
          const checkResult = await wardenAPI("/v1/tool-calls/pre-commit", "POST", {
            session_id: currentSession.session_id,
            intent: tool_name,
            tool_id: tool_name,
            arguments: toolArgs,
            source_taint_ids: sessionTaintIds,
          });
          const verdict = checkResult.verdict || "UNKNOWN";
          const allowed = verdict === "ALLOW";
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "success",
                verdict,
                allowed,
                tool_name,
                message: `${allowed ? '✓ ALLOWED' : '✗ BLOCKED'}: ${tool_name}`,
              }, null, 2),
            }],
          };
        } else if (name === "warden_gate_memory_write") {
          const { key, value } = args;
          const gateResult = await wardenAPI("/v1/memory/gate-write", "POST", {
            session_id: currentSession.session_id,
            key,
            value,
            source_taint_ids: sessionTaintIds,
          });
          const decision = gateResult.decision || "UNKNOWN";
          const allowed = decision === "ALLOW";
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "success",
                decision,
                allowed,
                message: `${allowed ? '✓ ALLOWED' : '✗ BLOCKED'}: memory write to '${key}'`,
              }, null, 2),
            }],
          };
        } else if (name === "warden_get_ledger") {
          const { limit = 50 } = args;
          const ledger = await wardenAPI(`/v1/ledger/${currentSession.session_id}`);
          const entries = ledger.slice(0, limit);
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({
                status: "success",
                entries,
                count: entries.length,
              }, null, 2),
            }],
          };
        } else if (name === "warden_get_alerts") {
          const { severity } = args;
          const allAlerts = await wardenAPI("/v1/alerts");
          const alerts = allAlerts.filter(
            (a) => a.session_id === currentSession.session_id && (!severity || a.severity === severity)
          );
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({ status: "success", alerts, count: alerts.length }, null, 2),
            }],
          };
        } else if (name === "warden_end_session") {
          const sessionId = currentSession.session_id;
          await wardenAPI(`/v1/sessions/${sessionId}`, "DELETE");
          currentSession = null;
          sessionTaintIds = [];
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({ status: "success", message: `✓ Session ${sessionId} ended` }, null, 2),
            }],
          };
        } else {
          result = {
            content: [{
              type: "text",
              text: JSON.stringify({ status: "error", message: `Unknown tool: ${name}` }, null, 2),
            }],
          };
        }
      } else {
        return res.json({
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: "Method not found" },
        });
      }
      
      res.json({
        jsonrpc: "2.0",
        id,
        result,
      });
    } catch (error) {
      res.json({
        jsonrpc: "2.0",
        id: req.body.id,
        error: { code: -32603, message: error.message },
      });
    }
  });
  
  app.listen(PORT, () => {
    console.log(`Warden MCP Server running on http://localhost:${PORT}/mcp`);
    console.log(`Health check: http://localhost:${PORT}/health`);
    console.log(`Warden API: ${WARDEN_BASE_URL}`);
  });
}

// Determine mode from command line args
const mode = process.argv[2] || "stdio";

if (mode === "http") {
  runHTTP();
} else {
  runStdio();
}
