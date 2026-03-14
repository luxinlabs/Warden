# Warden Integration Examples

This directory contains example scripts demonstrating how to integrate Warden with popular AI agent frameworks.

## Prerequisites

```bash
# Install Warden with integration dependencies
pip install -e .[integrations]

# Start Warden API server
uvicorn warden_api.main:app --reload
```

## Examples

### 1. LangChain Integration

**File:** `langchain_example.py`

Demonstrates wrapping LangChain tool execution with Warden's callback handler.

```bash
# Install LangChain
pip install langchain-core

# Run example
python examples/langchain_example.py
```

**Key Features:**
- `WardenLangChainCallbackHandler` intercepts tool calls
- Pre-commit checks before tool execution
- Memory write gating
- Automatic taint propagation

---

### 2. AutoGen Integration

**File:** `autogen_example.py`

Shows how to wrap AutoGen agent functions with Warden security.

```bash
# Install AutoGen
pip install pyautogen

# Run example
python examples/autogen_example.py
```

**Key Features:**
- `WardenAutoGenWrapper` wraps function execution
- Agent-level protection
- Function call pre-commit
- Async and sync function support

---

### 3. OpenAI API Integration

**File:** `openai_example.py`

Demonstrates securing OpenAI function calling with Warden.

```bash
# Install OpenAI SDK
pip install openai

# Set API key in .env
echo "OPENAI_API_KEY=sk-your-key-here" >> .env

# Run example
python examples/openai_example.py
```

**Key Features:**
- `WardenOpenAIWrapper` wraps OpenAI client
- Function call pre-commit before execution
- Prompt injection detection
- User message taint tracking

---

### 4. MCP (Model Context Protocol) Integration

**File:** `mcp_example.py`

Shows how to secure MCP tool calls with Warden gateway.

```bash
# Run example
python examples/mcp_example.py
```

**Key Features:**
- `WardenMCPGateway` intercepts tool calls
- Context-aware security checks
- Tool execution gating
- Memory write protection

---

## Common Patterns

### 1. Session Creation

All examples follow this pattern:

```python
from warden_sdk.client import WardenClient

client = WardenClient(base_url="http://127.0.0.1:8000")

async with client.session(
    agent_id="my-agent",
    tenant_id=str(uuid4()),
    policy="STRICT",  # or BALANCED, AUDIT_ONLY
    original_goal="User's original request",
) as session:
    # Your agent code here
    pass
```

### 2. Data Ingestion

Tag external data with taint levels:

```python
result = await session.ingest(
    artifact_id="unique-id",
    content="data content",
    source_uri="external://source",
    taint_level="TAINTED",  # or TRUSTED, DANGEROUS
)
taint_id = result["taint_id"]
```

### 3. Tool Pre-Commit

Before executing any tool/function:

```python
check = await session.pre_commit_tool_call(
    intent="tool_name",
    tool_id="tool_name",
    arguments={"arg": "value"},
    source_taint_ids=[taint_id],
)

if check["verdict"] != "ALLOW":
    raise Exception("Tool call blocked by Warden")
```

### 4. Memory Gating

Before writing to agent memory:

```python
result = await session.gate_memory_write(
    key="memory_key",
    value="memory_value",
    source_taint_ids=[taint_id],
)

if result["decision"] != "ALLOW":
    raise Exception("Memory write blocked by Warden")
```

---

## Policy Levels

- **STRICT**: Zero tolerance for tainted write operations
- **BALANCED**: Risk-based approval with supervisor model
- **AUDIT_ONLY**: Log everything, block only dangerous operations

---

## Security Features Demonstrated

✅ **Taint Tracking**: Every external input is tagged and tracked  
✅ **Pre-Commit Hooks**: All tool calls checked before execution  
✅ **Memory Gating**: Write operations validated against policy  
✅ **Prompt Injection Detection**: Malicious patterns blocked  
✅ **Provenance Ledger**: Immutable audit trail  
✅ **Intent Matching**: Verify actions align with user goals  

---

## Troubleshooting

### API Connection Error

```bash
# Ensure Warden API is running
uvicorn warden_api.main:app --reload
```

### Import Errors

```bash
# Install all integration dependencies
pip install -e .[integrations]
pip install langchain-core pyautogen openai
```

### OpenAI API Key

```bash
# Set in environment or .env file
export OPENAI_API_KEY=sk-your-key-here
```

---

## Next Steps

1. Review the example code
2. Adapt patterns to your use case
3. Configure policies for your security requirements
4. Monitor the dashboard at `http://127.0.0.1:8000/dashboard`
5. Check provenance ledger for audit trails

---

**🛡️ Stay secure with Warden!**
