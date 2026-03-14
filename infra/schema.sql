CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    agent_id TEXT NOT NULL,
    tenant_id UUID NOT NULL,
    policy TEXT NOT NULL,
    status TEXT NOT NULL,
    original_goal TEXT NOT NULL,
    started_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    ledger_root_hash TEXT
);

CREATE TABLE artifacts (
    id UUID PRIMARY KEY,
    session_id UUID REFERENCES sessions(id),
    source_uri TEXT,
    source_type TEXT,
    content_hash TEXT NOT NULL,
    taint_level TEXT NOT NULL,
    produced_by_agent TEXT,
    ingested_at TIMESTAMPTZ
);

CREATE TABLE invocations (
    id UUID PRIMARY KEY,
    session_id UUID REFERENCES sessions(id),
    tool_id TEXT NOT NULL,
    arguments JSONB,
    taint_chain_ids UUID[],
    supervisor_verdict TEXT,
    verdict_reasoning TEXT,
    committed_at TIMESTAMPTZ
);

CREATE TABLE ledger_entries (
    id UUID PRIMARY KEY,
    session_id UUID REFERENCES sessions(id),
    sequence_num BIGINT NOT NULL,
    previous_hash TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    entry_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE tool_registry (
    tool_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    side_effect_class TEXT NOT NULL DEFAULT 'READ_ONLY',
    sbom JSONB NOT NULL,
    slsa_level INTEGER,
    public_key TEXT NOT NULL,
    manifest_signature TEXT NOT NULL,
    registered_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

REVOKE UPDATE, DELETE ON TABLE ledger_entries FROM PUBLIC;
