const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';
const WS_BASE = import.meta.env.VITE_WS_BASE_URL || 'ws://localhost:8000';

export interface Rule {
  rule_id: string; rule_name: string; enabled: boolean; severity: string;
  attack_tactic: string; attack_technique_id: string; threshold: number | null; window_seconds: number | null;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function getToken(): string | null {
  return localStorage.getItem('thap_token');
}

export function setToken(token: string | null) {
  if (token) localStorage.setItem('thap_token', token);
  else localStorage.removeItem('thap_token');
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (options.body && !(options.body instanceof URLSearchParams)) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });

  if (res.status === 401 && token) {
    // Session expired or invalid — clear it automatically instead of making the
    // person open devtools and run localStorage.clear() by hand.
    setToken(null);
    localStorage.removeItem('thap_user');
    window.dispatchEvent(new Event('thap:unauthorized'));
  }

  if (!res.ok) {
    let detail: string = res.statusText;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") {
        detail = body.detail;
      } else if (Array.isArray(body.detail)) {
        // FastAPI validation errors: a list of { loc, msg, type } objects
        detail = body.detail.map((d: any) => d.msg || JSON.stringify(d)).join("; ");
      } else if (body.detail && typeof body.detail === "object") {
        detail = body.detail.msg || JSON.stringify(body.detail);
      }
    } catch {
      /* no json body */
    }
    throw new ApiError(res.status, detail);
  }

  if (res.status === 204) return undefined as T;
  return res.json();
}

export interface LoginResponse {
  access_token?: string;
  token_type?: string;
  role?: string;
  username?: string;
  mfa_required: boolean;
  mfa_token?: string;
  email_otp_required: boolean;
  email_otp_token?: string;
}

export const api = {
  login: (username: string, password: string) => {
    const body = new URLSearchParams({ username, password });
    return request<LoginResponse>('/api/auth/login', { method: 'POST', body });
  },
  mfaVerifyLogin: (mfa_token: string, code: string) =>
    request<LoginResponse>('/api/auth/mfa/verify-login', { method: 'POST', body: JSON.stringify({ mfa_token, code }) }),
  verifyLoginOtp: (email_otp_token: string, code: string) =>
    request<LoginResponse>('/api/auth/otp/verify-login', { method: 'POST', body: JSON.stringify({ email_otp_token, code }) }),

  signup: (username: string, email: string, password: string, organization_name: string) =>
    request<{ signup_token: string; email_status: string }>('/api/auth/signup', {
      method: 'POST',
      body: JSON.stringify({ username, email, password, organization_name }),
    }),
  signupVerify: (signup_token: string, code: string) =>
    request<LoginResponse>('/api/auth/signup/verify', { method: 'POST', body: JSON.stringify({ signup_token, code }) }),

  forgotPassword: (identifier: string) =>
    request<{ message: string; reset_token: string }>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ identifier }),
    }),
  resetPassword: (reset_token: string, code: string, new_password: string) =>
    request<{ success: boolean }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ reset_token, code, new_password }),
    }),

  mfaSetup: () => request<{ secret: string; provisioning_uri: string }>('/api/auth/mfa/setup', { method: 'POST' }),
  mfaEnable: (code: string) => request<{ mfa_enabled: boolean }>('/api/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ code }) }),
  mfaDisable: (password: string) =>
    request<{ mfa_enabled: boolean }>('/api/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ password }) }),

  me: () =>
    request<{ id: string; username: string; email: string; role: string; is_active: boolean; is_approved: boolean; mfa_enabled: boolean }>('/api/auth/me'),

  listUsers: () => request<import('./types').AdminUser[]>('/api/auth/users'),
  registerUser: (payload: { username: string; email: string; password: string; role: string }) =>
    request<import('./types').AdminUser>('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) }),
  approveUser: (id: string) =>
    request<import('./types').AdminUser>(`/api/auth/users/${id}/approve`, { method: 'POST' }),

  dashboardSummary: () => request<import('./types').DashboardSummary>('/api/dashboard/summary'),
  events: (limit = 50, minScore?: number) => request<{ total: number; items: import('./types').EventRow[] }>(
    `/api/events?limit=${limit}${minScore != null ? `&min_score=${minScore}` : ''}`
  ),
  rules: () => request<Rule[]>('/api/rules'),
  saveRule: (rule: Rule) => request('/api/rules/' + rule.rule_id, {method: 'PATCH', body: JSON.stringify(rule)}),
  flows: () => request<{status: string; experimental: boolean; threshold: number | null; drift: {state: string; psi?: number; samples?: number}; flows: {host: string; score: number | null; time: string; flagged: boolean | null}[]}>('/api/analytics/flows'),
  searchLeads: (params: URLSearchParams) => request<import('./types').LeadSummary[]>('/api/leads?' + params),
  leads: (status?: string) => request<import('./types').LeadSummary[]>(`/api/leads${status ? `?status=${status}` : ''}`),
  lead: (id: string) => request<import('./types').LeadDetail>(`/api/leads/${id}`),
  downloadReport: async (id: string) => {
    const response = await fetch(API_BASE + '/api/leads/' + id + '/report', {
      headers: { Authorization: 'Bearer ' + getToken() },
    });
    if (!response.ok) throw new Error('Report download failed');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await response.blob());
    link.download = 'incident-' + id + '.pdf';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  },
  updateLeadStatus: (id: string, status: string, disposition?: string) => request(`/api/leads/${id}/status?new_status=${status}${disposition ? "&disposition=" + disposition : ""}`, { method: 'PATCH' }),
  // undefined -> omit the query param entirely (backend defaults to "assign to me").
  // '' explicitly -> send `?analyst=` so the backend can distinguish "clear it" from "not specified".
  assignLead: (id: string, analyst?: string) =>
    request(`/api/leads/${id}/assign${analyst !== undefined ? `?analyst=${encodeURIComponent(analyst)}` : ''}`, { method: 'PATCH' }),
  addLeadNote: (id: string, note: string) => request(`/api/leads/${id}/notes?note=${encodeURIComponent(note)}`, { method: 'POST' }),

  entities: (type?: string) => request<import('./types').EntitySummary[]>(`/api/entities${type ? `?entity_type=${type}` : ''}`),
  entity: (id: string) => request(`/api/entities/${id}`),
  entityGraph: (opts: { minRisk?: number; centerEntityId?: string } = {}) => {
    const params = new URLSearchParams();
    if (opts.minRisk !== undefined) params.set('min_risk', String(opts.minRisk));
    if (opts.centerEntityId) params.set('center_entity_id', opts.centerEntityId);
    return request<{ nodes: any[]; edges: any[] }>(`/api/entities/graph?${params.toString()}`);
  },

  attackStories: () => request('/api/attack-stories'),
  threatIntel: () => request('/api/threat-intelligence'),
  pipelineHealth: () => request<import('./types').PipelineHealth>('/api/pipeline/health'),
  toggleCollector: (collectorId: string, enabled: boolean) =>
    request<{ id: string; enabled: boolean }>(`/api/collectors/${encodeURIComponent(collectorId)}/toggle`, {
      method: 'POST', body: JSON.stringify({ enabled }),
    }),
  anomalyScore: (hostId: string) => request(`/api/analytics/anomalies?host_id=${encodeURIComponent(hostId)}`),

  huntTemplates: () => request<{ templates: any[] }>('/api/hunts'),
  runHunt: (hypothesis_id: string, params: Record<string, string>, window_hours = 72) =>
    request('/api/hunts/query', { method: 'POST', body: JSON.stringify({ hypothesis_id, params, window_hours }) }),

  recordHuntOutcome: (payload: { pattern_signature: string; outcome: string; entity_key?: string; analyst_comment?: string; related_lead_id?: string }) =>
    request('/api/hunt-memory', { method: 'POST', body: JSON.stringify(payload) }),

  detectionGaps: (windowDays = 30) => request(`/api/detection-gaps?window_days=${windowDays}`),
  snapshotBaseline: (hostId: string) => request(`/api/baseline/snapshot?host_id=${encodeURIComponent(hostId)}`, { method: 'POST' }),
  baselineDrift: (hostId: string) => request(`/api/baseline/drift?host_id=${encodeURIComponent(hostId)}`),
  investigationReplay: (leadId: string) => request(`/api/leads/${leadId}/replay`),

  aiStatus: () => request<{ status: string }>('/api/ai/status'),
  aiSummarizeLead: (leadId: string) => request(`/api/ai/summarize-lead/${leadId}`, { method: 'POST' }),
  aiExplainStory: (storyId: string) => request(`/api/ai/explain-attack-story/${storyId}`, { method: 'POST' }),

};

export function openLiveSocket(channel: 'events' | 'detections' | 'leads' | 'system-health') {
  let ws: WebSocket | undefined;
  let stopped = false;
  let retry: number | undefined;
  let delay = 500;
  const live: { onmessage?: () => void; close: () => void } = {
    close() {
      stopped = true;
      window.clearTimeout(retry);
      ws?.close();
    },
  };
  function connect() {
    const token = getToken();
    if (stopped || !token) return;
    ws = new WebSocket(WS_BASE + '/ws/' + channel, ['thap', token]);
    ws.onopen = () => {
      delay = 500;
      live.onmessage?.();
    };
    ws.onmessage = () => live.onmessage?.();
    ws.onclose = () => {
      if (stopped) return;
      retry = window.setTimeout(connect, delay);
      delay = Math.min(delay * 2, 8000);
    };
  }
  connect();
  return live;
}
