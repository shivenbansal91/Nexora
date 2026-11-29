// REST + WebSocket client for the Nexora backend.
//
// Requests are same-origin. Vite proxies API and WebSocket traffic in dev.

import type { Incident, LiveStats, NexoraEvent } from "../types/nexora";

export function wsUrl(path = "/ws/events"): string {
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${window.location.host}${path}`;
}

async function getJSON<T>(path: string): Promise<T> {
  const res = await fetch(path);
  if (res.status === 401) window.dispatchEvent(new Event('nexora-session-ended'));
  if (!res.ok) throw new Error(`${path} -> ${res.status}`);
  return res.json() as Promise<T>;
}

async function submitCredentials(path: string, credentials: Record<string, string | boolean>, fallback: string) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(credentials),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(typeof data.detail === 'string' ? data.detail : fallback);
  }
}

export type RegistrationMode = 'local' | 'invite' | 'closed';

export const api = {
  session: () => getJSON<{ authenticated: boolean }>('/api/auth/session'),
  registration: () => getJSON<{ mode: RegistrationMode }>('/api/auth/registration'),
  login: (email: string, password: string, remember: boolean) =>
    submitCredentials('/api/auth/login', { email, password, remember }, 'Could not sign in. Check your details and try again.'),
  register: (email: string, password: string, invite_code: string) =>
    submitCredentials('/api/auth/register', { email, password, invite_code }, 'Could not create your account. Check your details and try again.'),
  logout: async () => {
    const response = await fetch('/api/auth/logout', { method: 'POST' });
    if (!response.ok) throw new Error('Could not sign out. Try again.');
  },
  health: () => getJSON<{ status: string; ml_models_loaded: boolean }>("/api/health"),
  events: (limit = 50, flaggedOnly = false) =>
    getJSON<NexoraEvent[]>(`/api/events?limit=${limit}&flagged_only=${flaggedOnly}`),
  incidents: (limit = 50) => getJSON<Incident[]>(`/api/incidents?limit=${limit}`),
  incident: (id: string) => getJSON<Incident>(`/api/incidents/${id}`),
  entities: () =>
    getJSON<{ users: string[]; ips: string[]; sessions: string[]; services: string[] }>(
      "/api/entities",
    ),
  metrics: () => getJSON<MetricsResponse>("/api/metrics"),
  attackTypes: () => getJSON<{ attack_types: string[] }>("/api/simulate/attack-types"),
  injectAttack: async (type: string) => {
    const res = await fetch(`/api/simulate/attack/${type}`, { method: "POST" });
    if (res.status === 401) window.dispatchEvent(new Event('nexora-session-ended'));
    if (!res.ok) throw new Error(`inject ${type} -> ${res.status}`);
    return res.json() as Promise<{ status: string; attack_type: string; injected: number }>;
  },
};

// ── Metrics response shape (from /api/metrics) ──────────────────────────────
export interface BinaryScores {
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate_benign?: number | null;
}

export interface PerClassMetric {
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

export interface MetricsResponse {
  live_evaluation?: {
    source?: string;
    note?: string;
    n_test?: number;
    generated_at?: string;
    anomaly_detection?: BinaryScores & { per_attack_recall?: Record<string, number> };
  };
  detection: {
    source?: string;
    note?: string;
    model?: string;
    macro_f1?: number;
    accuracy?: number;
    n_train?: number;
    n_validation?: number;
    n_test?: number;
    evaluated_at?: string;
    attack_detection?: BinaryScores;
    false_positive_rate_benign?: number | null;
    labels?: string[];
    per_class?: Record<string, PerClassMetric>;
    anomaly_detection?: BinaryScores & {
      model: string;
      threshold: number;
      preprocessing?: string;
      validation_fpr_budget?: number;
    } | null;
    confusion_matrix?: number[][];
  };
  correlation: {
    attacks_tested: number;
    correctly_reconstructed: number;
    accuracy: number;
    per_type: Record<string, boolean>;
  };
  runtime: {
    ml_models_loaded: boolean;
    max_detection_latency_seconds: number;
  } & LiveStats;
}

// ── WebSocket with auto-reconnect ────────────────────────────────────────────
export type WsMessage =
  | { type: "event"; data: NexoraEvent }
  | { type: "incident"; data: Incident }
  | { type: "stats"; data: LiveStats };

export function openEventSocket(
  onMessage: (msg: WsMessage) => void,
  onStatus?: (connected: boolean) => void,
): () => void {
  let ws: WebSocket | null = null;
  let closed = false;
  let retry = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const connect = () => {
    if (closed) return;
    ws = new WebSocket(wsUrl());
    ws.onopen = () => {
      retry = 0;
      onStatus?.(true);
    };
    ws.onmessage = (ev) => {
      try {
        onMessage(JSON.parse(ev.data) as WsMessage);
      } catch {
        /* ignore malformed */
      }
    };
    ws.onclose = () => {
      onStatus?.(false);
      if (closed) return;
      void api.session().then(({ authenticated }) => {
        if (!closed && !authenticated) window.dispatchEvent(new Event('nexora-session-ended'));
      }).catch(() => {});
      retry = Math.min(retry + 1, 6);
      timer = setTimeout(connect, 500 * retry);
    };
    ws.onerror = () => ws?.close();
  };

  connect();

  return () => {
    closed = true;
    if (timer) clearTimeout(timer);
    ws?.close();
  };
}
