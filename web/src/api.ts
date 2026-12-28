// Typed access to the LastGasp localhost API. Every call goes to the same
// origin that served the page. Only EventSource needs a query token.

export class UnauthorizedError extends Error {
  constructor() {
    super("unauthorized: a valid token is required");
    this.name = "UnauthorizedError";
  }
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const TOKEN_KEY = "lastgasp.token";

// readToken returns the token from the page URL first, then localStorage.
// A token found in the URL is remembered so a reload of a clean URL works.
export function readToken(): string {
  try {
    const url = new URL(window.location.href);
    const fromQuery = url.searchParams.get("token");
    if (fromQuery) {
      try {
        window.localStorage.setItem(TOKEN_KEY, fromQuery);
      } catch {
        // private mode or storage disabled: the URL token still works
      }

      return fromQuery;
    }
    return window.localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveToken(token: string): void {
  try {
    window.localStorage.setItem(TOKEN_KEY, token);
  } catch {
    // ignore storage failures; the in-memory token still works for this tab
  }
}

export function clearToken(): void {
  try {
    window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore
  }
}

let currentToken = "";

export const desktop = typeof window !== "undefined" && "runtime" in window && "wails" in window;

export function setToken(token: string): void {
  currentToken = token;
  if (token) saveToken(token);
  else clearToken();
}

export function getToken(): string {
  if (desktop) return "";
  if (!currentToken) currentToken = readToken();
  return currentToken;
}

function withToken(path: string, token: string): string {
  if (!token) return path;
  return path + (path.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(token);
}

async function getJSON<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, {
    signal,
    headers: { Authorization: "Bearer " + getToken(), Accept: "application/json" },
    cache: "no-store",
  });
  if (res.status === 401) throw new UnauthorizedError();
  if (!res.ok) {
    let message = `request failed (${res.status})`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // keep the generic message
    }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as T;
}

// --- shapes of the API documents ------------------------------------------------

export type LayerName = "link" | "address" | "gateway" | "internet" | "dns" | "app";

export const LAYERS: LayerName[] = ["link", "address", "gateway", "internet", "dns", "app"];

export interface Verdict {
  incident_id?: string;
  started_at?: string;
  ended_at?: string;
  duration_s?: number;
  status?: string;
  broken_layer?: string;
  confidence?: string;
  verdict?: string;
  evidence?: { at?: string; layer?: string; kind?: string; ref?: string; detail?: string }[];
  ruled_out?: string[];
  next_step?: string;
  coverage_gap?: boolean;
  reason?: string;
}

export interface Coverage {
  id: number;
  started_at: string;
  ended_at?: string;
  watching: boolean;
  reason: string;
  note?: string;
}

export interface CoverageSummary {
  since?: string;
  until?: string;
  watching_s?: number;
  gap_s?: number;
  gaps?: number;
  open?: boolean;
  last_gap_reason?: string;
  covered_fraction?: number;
}

export interface ProbeCounters {
  probes: number;
  ok: number;
  failed: number;
  last_probe_at?: string;
  last_ok: boolean;
}

export interface Status {
  schema: string;
  source: string;
  version?: string;
  capture?: { enabled: boolean; running: boolean; interface?: string; last_error?: string; kernel_drops?: number; ring?: { packets: number } };
  daemon_running: boolean;
  at: string;
  started_at?: string;
  uptime_s: number;
  db_path?: string;
  active_iface?: string;
  gateway?: string;
  dns?: string[];
  network?: string;
  ssid?: string;
  coverage?: CoverageSummary;
  current_coverage?: Coverage;
  probes?: Record<string, ProbeCounters>;
  incidents?: {
    open: number;
    total: number;
    latest_id?: string;
    latest_layer?: string;
    latest_phase?: string;
    latest_kind?: string;
  };
  notes?: string[];
}

export interface Network {
  identity: string;
  iface: string;
  gateway_ip: string;
  gateway_mac: string;
  ssid: string;
  first_seen: string;
  last_seen: string;
}

export interface Incident {
  id: string;
  kind: string;
  layer: string;
  phase: string;
  started_at: string;
  drop_started_at?: string;
  last_failure_at?: string;
  ended_at?: string;
  closed_at?: string;
  drops: number;
  close_reason?: string;
  coverage_gap: boolean;
  window_from?: string;
  window_to?: string;
  network?: string;
  verdict: Verdict | null;
  updated_at?: string;
}

export interface IncidentEnvelope {
  schema: string;
  incident: Incident;
}

export interface Sample {
  at: string;
  layer: string;
  role: string;
  proto: string;
  target: string;
  ok: boolean;
  latency_ms: number;
  class?: string;
  error?: string;
  iface?: string;
}

export interface TimelinePoint {
  at: string;
  ok: number;
  total: number;
  loss: number;
  median_ms: number;
  p95_ms: number;
  max_ms: number;
}

export interface TimelineSeries {
  role: string;
  target: string;
  proto: string;
  bucket_s: number;
  points: TimelinePoint[];
}

export interface TimelineLayer {
  layer: string;
  series: TimelineSeries[];
}

export interface Timeline {
  schema: string;
  since: string;
  until: string;
  generated_at: string;
  layers: TimelineLayer[];
  coverage: Coverage[];
  incidents: Incident[];
  coverage_gap: string[];
}

export interface Frame {
  Ethertype?: number;
  VLAN?: boolean;
  ARP?: boolean;
  IPVersion?: number;
  Protocol?: number;
  SrcIP?: string;
  DstIP?: string;
  SrcPort?: number;
  DstPort?: number;
  TCPFlags?: number;
  HeaderLen?: number;
  PayloadLen?: number;
  DNSNames?: string[] | null;
}

export interface PacketSummary {
  at: string;
  length: number;
  kept: number;
  note?: string;
  frame?: Frame;
}

export interface Step {
  at: string;
  layer: string;
  kind: string;
  detail: string;
  state?: string;
}

export interface LayerState {
  layer: string;
  state: string;
  detail?: string;
  at: string;
}

export interface Replay {
  schema: string;
  incident_id: string;
  states_at: string;
  steps: Step[];
  states: LayerState[];
  packets: PacketSummary[];
  has_capture: boolean;
  packets_truncated: boolean;
  notes: string[];
}

export interface StreamEvent {
  schema: string;
  server_time: string;
  status: Status;
  incident_count?: number;
  latest_incident_id?: string;
  latest_incident_at?: string;
}

// --- endpoints -----------------------------------------------------------------

export const getStatus = (signal?: AbortSignal) => getJSON<Status>("/v1/status", signal);
export const getNetworks = (limit = 10, signal?: AbortSignal) =>
  getJSON<{ networks: Network[] }>(`/v1/networks?limit=${limit}`, signal);
export const getIncidents = (limit = 50, signal?: AbortSignal) =>
  getJSON<{ incidents: Incident[] }>(`/v1/incidents?limit=${limit}`, signal);
export const getIncident = (id: string, signal?: AbortSignal) =>
  getJSON<IncidentEnvelope>(`/v1/incidents/${encodeURIComponent(id)}`, signal);
export const getReplay = (id: string, at?: string, packetsAll?: boolean, signal?: AbortSignal) => {
  const q = new URLSearchParams();
  if (at) q.set("at", at);
  if (packetsAll) q.set("packets", "all");
  const qs = q.toString();
  return getJSON<Replay>(`/v1/incidents/${encodeURIComponent(id)}/replay${qs ? "?" + qs : ""}`, signal);
};
export const getTimeline = (since: Date, until: Date, signal?: AbortSignal) => {
  const q = new URLSearchParams({ since: since.toISOString(), until: until.toISOString() });
  return getJSON<Timeline>(`/v1/timeline?${q.toString()}`, signal);
};

export function bundleURL(id: string, redact: boolean): string {
  const q = new URLSearchParams({ redact: redact ? "1" : "0" });

  return `/v1/incidents/${encodeURIComponent(id)}/bundle?${q.toString()}`;
}

export function streamURL(): string {
  return withToken("/v1/stream", getToken());
}

// --- small formatting helpers ----------------------------------------------------

export function fmtTime(iso: string | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function fmtClock(iso: string | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtDuration(seconds: number | undefined): string {
  if (seconds === undefined || Number.isNaN(seconds)) return "—";
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

export function fmtMs(ms: number | undefined | null): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return "—";
  if (ms < 10) return `${ms.toFixed(1)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function protoName(f: Frame | undefined): string {
  if (!f) return "unknown";
  if (f.ARP) return "ARP";
  switch (f.Protocol) {
    case 6:
      return "TCP";
    case 17:
      return "UDP";
    case 1:
      return "ICMP";
    case 58:
      return "ICMPv6";
    default:
      return f.IPVersion ? `IP/${f.Protocol ?? "?"}` : "other";
  }
}

export function protoColor(layer: string): string {
  switch (layer) {
    case "link":
      return "#8b9cb3";
    case "address":
      return "#b48ead";
    case "gateway":
      return "#88c0d0";
    case "internet":
      return "#5e81ac";
    case "dns":
      return "#ebcb8b";
    case "app":
      return "#a3be8c";
    default:
      return "#8b9cb3";
  }
}
