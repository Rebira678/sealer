const API_BASE = '/api';

async function fetchJSON<T>(url: string, options?: RequestInit): Promise<T> {
  const token = localStorage.getItem('api_token') || '';
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options?.headers as Record<string, string>),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const res = await fetch(`${API_BASE}${url}`, {
    ...options,
    headers,
  });
  if (res.status === 401) {
    window.dispatchEvent(new Event('auth:unauthorized'));
    throw new Error('API error: 401 Unauthorized — invalid or missing API token');
  }
  if (!res.ok) throw new Error(`API error: ${res.status} ${res.statusText}`);
  return res.json();
}

export const api = {
  getOverview: () => fetchJSON<import('../types/api').Overview>('/overview'),
  getFindings: () => fetchJSON<import('../types/api').Finding[]>('/findings'),
  getFinding: (id: number) => fetchJSON<import('../types/api').Finding>(`/findings/${id}`),
  triggerScan: () => fetchJSON<import('../types/api').Scan>('/scan', { method: 'POST' }),
  approveFinding: (id: number) => fetchJSON<void>(`/findings/${id}/approve`, { method: 'POST' }),
  dismissFinding: (id: number) => fetchJSON<void>(`/findings/${id}/dismiss`, { method: 'POST' }),
  revertFinding: (id: number) => fetchJSON<void>(`/findings/${id}/revert`, { method: 'POST' }),
  getSettings: () => fetchJSON<import('../types/api').Repository>('/settings'),
  updateSettings: (data: Partial<import('../types/api').Repository>) => fetchJSON<void>('/settings', { method: 'PUT', body: JSON.stringify(data) }),
  getAuditLog: () => fetchJSON<import('../types/api').AuditEvent[]>('/audit'),
};
