export type ScanStatus = 'idle' | 'running' | 'completed' | 'stopped' | 'error';

export type ProbeStatus = 'ok' | 'high_latency' | 'timeout' | 'error';

export type XrayProtocol = 'vless' | 'vmess' | 'trojan';

export type ProbeMode = 'trace' | 'ws';

export interface CidrEntry {
  cidr: string;
  label: string;
  ipCount: number;
  official: boolean;
}

export interface ScanConfig {
  cidrs: string[];
  protocol: XrayProtocol;
  probeMode: ProbeMode;
  port: number;
  sni: string;
  hostHeader: string;
  wsPath: string;
  sampleSize: number;
  concurrency: number;
  timeoutMs: number;
  maxLatencyMs: number;
  attempts: number;
}

export interface ProbeResult {
  ip: string;
  port: number;
  status: ProbeStatus;
  httpStatus: number | null;
  wsUpgraded: boolean | null;
  tcpMs: number | null;
  tlsMs: number | null;
  ttfbMs: number | null;
  avgMs: number | null;
  minMs: number | null;
  maxMs: number | null;
  jitterMs: number | null;
  colo: string | null;
  loc: string | null;
  cfRay: string | null;
  tlsVersion: string | null;
  httpVersion: string | null;
  error: string | null;
  checkedAt: string;
}

export interface ScanSummary {
  total: number;
  completed: number;
  ok: number;
  highLatency: number;
  failed: number;
  bestLatencyMs: number | null;
  avgLatencyMs: number | null;
  topColos: Array<{ colo: string; count: number; avgMs: number }>;
}

export interface ScanSession {
  id: string;
  status: ScanStatus;
  config: ScanConfig;
  startedAt: string;
  finishedAt: string | null;
  results: ProbeResult[];
  summary: ScanSummary;
  error?: string;
}

export const ALLOWED_PORTS = [443, 2053, 2083, 2087, 2096, 8443] as const;

export const XRAY_PROTOCOLS: ReadonlyArray<{
  value: XrayProtocol;
  label: string;
}> = [
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
  { value: 'trojan', label: 'Trojan' },
];

export const DEFAULT_SNI = 'cloudflare.com';
