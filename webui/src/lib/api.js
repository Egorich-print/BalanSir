// Thin, hardware-agnostic client for the BalanSir REST API.
// Handles legacy flat JSON and the new /api/v1 envelope, request-id tracing,
// typed errors and token auth. All system logic lives in the Rust daemon.

const BASE =
  (typeof import.meta !== 'undefined' &&
    import.meta.env &&
    import.meta.env.VITE_BALANSIR_API_BASE) ||
  '';

let token = (typeof localStorage !== 'undefined' && localStorage.getItem('balansir_token')) || '';

export function setToken(value) {
  token = value || '';
  if (typeof localStorage !== 'undefined') {
    if (token) localStorage.setItem('balansir_token', token);
    else localStorage.removeItem('balansir_token');
  }
}

export function getToken() {
  return token;
}

/** Typed API error with code + request id (from envelope or X-Request-Id header). */
export class ApiError extends Error {
  constructor(message, { status, code, requestId, details } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'UNKNOWN';
    this.requestId = requestId || null;
    this.details = details || null;
  }
}

function unwrapEnvelope(json, requestId) {
  // New envelope: { success, data, error, meta }
  if (json && typeof json === 'object' && 'success' in json) {
    if (json.success) {
      // attach meta for callers that care (e.g. platform badge)
      const data = json.data;
      // if data is an object, attach __meta non-enumerably for convenience
      if (data && typeof data === 'object' && json.meta) {
        try { Object.defineProperty(data, '__meta', { value: json.meta, enumerable: false }); } catch {}
      }
      return data ?? json;
    }
    const err = json.error || {};
    throw new ApiError(err.message || 'API error', {
      status: 400,
      code: err.code || 'API_ERROR',
      requestId: json.meta?.request_id || requestId,
      details: err.details || null,
    });
  }
  return json;
}

async function req(path, options = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  // Merge caller headers first (callers may add Content-Type overrides etc).
  if (options.headers) Object.assign(headers, options.headers);
  // Then re-stamp the protected headers so they always win over any
  // caller-supplied value — a caller must not be able to spoof the
  // request_id or downgrade auth.
  headers['X-Request-Id'] = cryptoRandomId();
  if (token) headers.Authorization = `Bearer ${token}`;
  const resp = await fetch(BASE + path, { headers, ...options });
  const requestId = resp.headers.get('x-request-id') || headers['X-Request-Id'];
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    let details = null;
    try { details = JSON.parse(text); if (details && 'error' in details) details = details.error; } catch {}
    const msg = (details && (details.message || details.error)) || text.slice(0, 400) || resp.statusText;
    throw new ApiError(`${resp.status} ${msg}`, { status: resp.status, code: details?.code || `HTTP_${resp.status}`, requestId, details });
  }
  const ct = resp.headers.get('content-type') || '';
  if (!ct.includes('application/json')) return resp.text();
  const json = await resp.json();
  return unwrapEnvelope(json, requestId);
}

let _ctr = 0;
function cryptoRandomId() {
  try {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
  } catch {}
  return `req-${Date.now().toString(36)}-${++_ctr}`;
}

export const api = {
  // Prefer envelope routes; fall back to legacy when needed (old daemon).
  // Network errors only (TypeError) — a 401 from v1 must propagate as
  // an envelope `error.code`, not be hidden behind a second 401.
  health: () => req('/api/v1/health').catch((e) => (e instanceof ApiError ? Promise.reject(e) : req('/health'))),
  healthRaw: () => req('/health'),
  ready: () => req('/api/v1/ready').catch(() => req('/ready')),
  version: () => req('/api/v1/version').catch(() => req('/version')),
  platform: () => req('/api/v1/platform'),
  openapi: () => req('/openapi.json'),
  // legacy flat (also available under envelope but kept for compat)
  desired: () => req('/desired'),
  actual: () => req('/actual'),
  state: () => req('/state'),
  reconcile: () => req('/reconcile', { method: 'POST' }),
  metrics: () => req('/metrics'),
  events: () => req('/events'),

  subsystems: () => req('/subsystems'),
  b4: () => req('/b4'),
  setB4Paused: (paused) =>
    req('/b4/pause', { method: 'POST', body: JSON.stringify({ paused }) }),
  dpi: () => req('/dpi'),
  setDpiPaused: (paused) =>
    req('/dpi/pause', { method: 'POST', body: JSON.stringify({ paused }) }),
  b4Discovery: () => req('/b4/discovery'),
  notifyB4Discovery: (domain) =>
    req('/b4/discovery/notify', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),

  wifi: () => req('/wifi'),
  wifiScan: (iface) =>
    req('/wifi/scan', { method: 'POST', body: JSON.stringify({ interface: iface }) }),
  wifiConnect: (body) =>
    req('/wifi/connect', { method: 'POST', body: JSON.stringify(body) }),
  wifiDisconnect: (iface) =>
    req('/wifi/disconnect', {
      method: 'POST',
      body: JSON.stringify({ interface: iface }),
    }),
  mptcp: () => req('/mptcp'),
  setMptcpEnabled: (enabled) =>
    req('/mptcp/enabled', {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),
  setMptcpEndpoints: (endpoints) =>
    req('/mptcp/endpoints', {
      method: 'POST',
      body: JSON.stringify({ endpoints }),
    }),

  xray: () => req('/xray'),
  setXrayPaused: (paused) =>
    req('/xray/pause', { method: 'POST', body: JSON.stringify({ paused }) }),
  xraySelect: (profile) =>
    req('/xray/select', {
      method: 'POST',
      body: JSON.stringify({ profile }),
    }),
  xrayRotate: () => req('/xray/rotate', { method: 'POST' }),

  vpnPool: () => req('/vpn/pool'),
  setVpnPaused: (paused) =>
    req('/vpn/pause', { method: 'POST', body: JSON.stringify({ paused }) }),
  vpnRefresh: () => req('/vpn/refresh', { method: 'POST' }),
  vpnRotate: () => req('/vpn/rotate', { method: 'POST' }),
  vpnPin: (profileId) =>
    req('/vpn/pin', {
      method: 'POST',
      body: JSON.stringify({ profile_id: profileId }),
    }),
  vpnProfiles: () => req('/vpn/profiles'),
  otaStatus: () => req('/ota/status'),
  otaBootConfirm: () => req('/ota/boot-confirm', { method: 'POST' }),
  otaRollback: () => req('/ota/rollback', { method: 'POST' }),
  pathDecision: () => req('/path/decision'),

  qos: () => req('/qos'),
  setQos: (interfaces) =>
    req('/qos', { method: 'POST', body: JSON.stringify({ interfaces }) }),
  removeQos: (interfaceName) =>
    req(`/qos/${encodeURIComponent(interfaceName)}`, { method: 'DELETE' }),

  interfaces: () => req('/interfaces'),
  restoreMac: (mac) =>
    req(`/interfaces/${encodeURIComponent(mac)}/mac/restore`, {
      method: 'POST',
    }),
  setMac: (mac, newMac) =>
    req(`/interfaces/${encodeURIComponent(mac)}/mac`, {
      method: 'POST',
      body: JSON.stringify({ mac: newMac }),
    }),

  dnsDashboard: (params) => req('/dns/dashboard' + (params || '')),
  tailscale: () => req('/tailscale'),
  tailscaleUp: (authKey) =>
    req('/tailscale/up', {
      method: 'POST',
      body: JSON.stringify({ auth_key: authKey || null }),
    }),
  tailscaleDown: () => req('/tailscale/down', { method: 'POST' }),
  tailscaleReconnect: () => req('/tailscale/reconnect', { method: 'POST' }),
  tailscaleRoutes: (routes, exitNode) =>
    req('/tailscale/routes', {
      method: 'POST',
      body: JSON.stringify({ routes, exit_node: exitNode }),
    }),

  system: () => req('/system'),
};

export function subsystemEventUrl() {
  // EventSource cannot send Authorization headers, so the bearer token is
  // passed as a query string. The daemon accepts both `Authorization` and
  // `?token=...` for `/subsystems/events` (and `/api/v1/subsystems/events`).
  // Tokens never land in server logs because the route handler only reads
  // them via `verify_header` (which strips query for non-event routes).
  if (!token) return BASE + '/subsystems/events';
  const u = new URL(BASE + '/subsystems/events', window.location.origin);
  u.searchParams.set('token', token);
  return u.pathname + u.search;
}

export function fmtBytes(n) {
  if (n == null) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  let v = Number(n);
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

export function fmtRate(bytesPerSec) {
  if (bytesPerSec == null) return '—';
  return `${fmtBytes(bytesPerSec)}/s`;
}

// Human labels for platform kinds (hardware-agnostic UI)
export function platformLabel(kind) {
  const m = { rpi3: 'Raspberry Pi 3B', rk68: 'RK68', 'qemu-virt': 'QEMU virt', generic: 'Generic', mock: 'Mock' };
  return m[kind] || kind || 'Unknown';
}
