export enum Policy {
  STRICT = 'STRICT',
  BALANCED = 'BALANCED',
  AUDIT_ONLY = 'AUDIT_ONLY',
}

type WardenOptions = {
  apiKey: string;
  baseUrl?: string;
};

type WrapOptions = {
  policy: Policy;
  agentId: string;
  tenantId?: string;
  originalGoal?: string;
};

export class Warden {
  private apiKey: string;
  private baseUrl: string;

  constructor(opts: WardenOptions) {
    this.apiKey = opts.apiKey;
    this.baseUrl = opts.baseUrl ?? 'http://127.0.0.1:8000';
  }

  private headers(): HeadersInit {
    return {
      Authorization: `Bearer ${this.apiKey}`,
      'Content-Type': 'application/json',
    };
  }

  async createSession(input: {
    agent_id: string;
    tenant_id: string;
    policy: Policy;
    original_goal: string;
  }) {
    const res = await fetch(`${this.baseUrl}/v1/sessions`, {
      method: 'POST',
      headers: this.headers(),
      body: JSON.stringify(input),
    });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  async wrap<T>(fn: () => Promise<T>, options: WrapOptions): Promise<T> {
    const tenantId = options.tenantId ?? crypto.randomUUID();
    const session = await this.createSession({
      agent_id: options.agentId,
      tenant_id: tenantId,
      policy: options.policy,
      original_goal: options.originalGoal ?? '',
    });
    try {
      return await fn();
    } finally {
      await fetch(`${this.baseUrl}/v1/sessions/${session.id}`, {
        method: 'DELETE',
        headers: this.headers(),
      });
    }
  }
}
