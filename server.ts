import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const MAX_STORED_SCANS = 20;
const MAX_TRACE_BYTES = 8192;
const ALLOWED_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]);
const ALLOWED_PROTOCOLS = new Set(['vless', 'vmess', 'trojan']);
const HOSTNAME_RE =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const WS_PATH_RE = /^\/[A-Za-z0-9\-._~/%?=&:+@!$'()*,;]*$/;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

interface OfficialCidrDef {
  cidr: string;
  label: string;
}

interface ParsedCidr {
  cidr: string;
  start: number;
  end: number;
  prefix: number;
  count: number;
}

type ScanStatus = 'running' | 'completed' | 'stopped' | 'error';
type ProbeStatus = 'ok' | 'high_latency' | 'timeout' | 'error';
type XrayProtocol = 'vless' | 'vmess' | 'trojan';
type ProbeMode = 'trace' | 'ws';

interface ScanConfig {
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

interface ProbeResult {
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

interface ScanSummary {
  total: number;
  completed: number;
  ok: number;
  highLatency: number;
  failed: number;
  bestLatencyMs: number | null;
  avgLatencyMs: number | null;
  topColos: Array<{ colo: string; count: number; avgMs: number }>;
}

interface ScanSession {
  id: string;
  status: ScanStatus;
  config: ScanConfig;
  startedAt: string;
  finishedAt: string | null;
  results: ProbeResult[];
  summary: ScanSummary;
  error?: string;
}

interface InternalScanJob {
  session: ScanSession;
  controller: AbortController;
}

interface SingleProbeOutcome {
  ok: boolean;
  timedOut: boolean;
  httpStatus: number | null;
  wsUpgraded: boolean | null;
  tcpMs: number | null;
  tlsMs: number | null;
  ttfbMs: number | null;
  colo: string | null;
  loc: string | null;
  cfRay: string | null;
  tlsVersion: string | null;
  httpVersion: string | null;
  error: string | null;
}

const OFFICIAL_CF_CIDRS: OfficialCidrDef[] = [
  { cidr: '104.16.0.0/13', label: 'Cloudflare Anycast Primary' },
  { cidr: '104.24.0.0/14', label: 'Cloudflare Anycast Secondary' },
  { cidr: '172.64.0.0/13', label: 'Cloudflare Edge Block A' },
  { cidr: '162.158.0.0/15', label: 'Cloudflare Edge Block B' },
  { cidr: '108.162.192.0/18', label: 'Cloudflare Edge Block C' },
  { cidr: '141.101.64.0/18', label: 'Cloudflare Edge Block D' },
  { cidr: '188.114.96.0/20', label: 'Cloudflare Edge Block E' },
  { cidr: '190.93.240.0/20', label: 'Cloudflare Edge Block F' },
  { cidr: '173.245.48.0/20', label: 'Cloudflare Legacy Anycast' },
  { cidr: '198.41.128.0/17', label: 'Cloudflare CDN Pool' },
  { cidr: '103.21.244.0/22', label: 'Cloudflare APAC A' },
  { cidr: '103.22.200.0/22', label: 'Cloudflare APAC B' },
  { cidr: '103.31.4.0/22', label: 'Cloudflare APAC C' },
  { cidr: '197.234.240.0/22', label: 'Cloudflare EMEA/AF' },
  { cidr: '131.0.72.0/22', label: 'Cloudflare LATAM' },
];

function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

function parseCidr(raw: string): ParsedCidr | null {
  const trimmed = raw.trim();
  const slashIdx = trimmed.indexOf('/');
  const ipStr = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixStr = slashIdx === -1 ? '32' : trimmed.slice(slashIdx + 1);

  const ipInt = ipv4ToInt(ipStr);
  if (ipInt === null) return null;
  if (!/^\d{1,2}$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > 32) return null;

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const start = (ipInt & mask) >>> 0;
  const count = 2 ** (32 - prefix);
  const end = (start + count - 1) >>> 0;
  return {
    cidr: `${intToIpv4(start)}/${prefix}`,
    start,
    end,
    prefix,
    count,
  };
}

const OFFICIAL_PARSED: ParsedCidr[] = OFFICIAL_CF_CIDRS.map((entry) => {
  const parsed = parseCidr(entry.cidr);
  if (!parsed) {
    throw new Error(`Invalid official CIDR definition: ${entry.cidr}`);
  }
  return parsed;
});

function isCidrWithinOfficialCloudflare(target: ParsedCidr): boolean {
  return OFFICIAL_PARSED.some(
    (range) => target.start >= range.start && target.end <= range.end,
  );
}

function sampleUniqueIps(cidrs: ParsedCidr[], sampleSize: number): string[] {
  const totalAvailable = cidrs.reduce((acc, c) => acc + c.count, 0);
  const targetCount = Math.min(sampleSize, totalAvailable);
  const picked = new Set<number>();

  let attempts = 0;
  const maxAttempts = targetCount * 20;

  while (picked.size < targetCount && attempts < maxAttempts) {
    attempts += 1;
    const range = cidrs[crypto.randomInt(0, cidrs.length)];
    let offset = 0;
    if (range.count > 4) {
      offset = crypto.randomInt(1, range.count - 1);
    } else if (range.count > 1) {
      offset = crypto.randomInt(0, range.count);
    }
    const candidate = (range.start + offset) >>> 0;
    const lastOctet = candidate & 255;
    if (range.count >= 256 && (lastOctet === 0 || lastOctet === 255)) {
      continue;
    }
    picked.add(candidate);
  }

  return Array.from(picked).map((val) => intToIpv4(val));
}

function roundMs(ns: bigint): number {
  return Math.round((Number(ns) / 1e6) * 10) / 10;
}

function parseTraceBody(body: string): {
  colo: string | null;
  loc: string | null;
  tlsVersion: string | null;
  httpVersion: string | null;
} {
  const fields: Record<string, string> = {};
  for (const line of body.split('\n')) {
    const eq = line.indexOf('=');
    if (eq > 0) {
      const k = line.slice(0, eq).trim();
      const v = line.slice(eq + 1).trim();
      fields[k] = v;
    }
  }
  return {
    colo: fields.colo || null,
    loc: fields.loc || null,
    tlsVersion: fields.tls || null,
    httpVersion: fields.http || null,
  };
}

function extractHeaderString(
  val: string | string[] | undefined,
): string | null {
  if (typeof val === 'string' && val.trim()) return val.trim();
  if (Array.isArray(val) && typeof val[0] === 'string' && val[0].trim()) {
    return val[0].trim();
  }
  return null;
}

function extractColoFromCfRay(cfRay: string | null): string | null {
  if (!cfRay) return null;
  const idx = cfRay.lastIndexOf('-');
  if (idx === -1 || idx === cfRay.length - 1) return null;
  const colo = cfRay.slice(idx + 1).trim().toUpperCase();
  return /^[A-Z]{3}$/.test(colo) ? colo : null;
}

function singleHttpsProbe(
  ip: string,
  port: number,
  sni: string,
  hostHeader: string,
  timeoutMs: number,
  signal: AbortSignal,
): Promise<SingleProbeOutcome> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({
        ok: false,
        timedOut: false,
        httpStatus: null,
        wsUpgraded: null,
        tcpMs: null,
        tlsMs: null,
        ttfbMs: null,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion: null,
        httpVersion: null,
        error: 'Scan aborted',
      });
      return;
    }

    const startNs = process.hrtime.bigint();
    let tcpMs: number | null = null;
    let tlsMs: number | null = null;
    let ttfbMs: number | null = null;
    let settled = false;
    let timedOut = false;

    const finish = (outcome: SingleProbeOutcome) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      clearTimeout(timer);
      resolve(outcome);
    };

    const req = https.request(
      {
        host: ip,
        port,
        path: '/cdn-cgi/trace',
        method: 'GET',
        servername: sni,
        headers: {
          Host: hostHeader,
          'User-Agent': 'luci-app-cfscanner-web/1.0',
          Connection: 'close',
        },
        agent: false,
        rejectUnauthorized: true,
      },
      (res) => {
        if (ttfbMs === null) {
          ttfbMs = roundMs(process.hrtime.bigint() - startNs);
        }
        const cfRay = extractHeaderString(res.headers['cf-ray']);
        const chunks: Buffer[] = [];
        let bytes = 0;

        res.on('data', (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes <= MAX_TRACE_BYTES) {
            chunks.push(chunk);
          }
        });

        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          const parsed = parseTraceBody(body);
          const statusCode = res.statusCode ?? null;
          const colo = parsed.colo ?? extractColoFromCfRay(cfRay);
          const ok = statusCode !== null && statusCode >= 200 && statusCode < 400;
          finish({
            ok,
            timedOut: false,
            httpStatus: statusCode,
            wsUpgraded: null,
            tcpMs,
            tlsMs,
            ttfbMs,
            colo,
            loc: parsed.loc,
            cfRay,
            tlsVersion: parsed.tlsVersion,
            httpVersion:
              parsed.httpVersion ??
              (res.httpVersion ? `http/${res.httpVersion}` : null),
            error:
              statusCode !== null && statusCode >= 400
                ? `HTTP ${statusCode}`
                : null,
          });
        });
      },
    );

    const onAbort = () => {
      req.destroy();
      finish({
        ok: false,
        timedOut: false,
        httpStatus: null,
        wsUpgraded: null,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion: null,
        httpVersion: null,
        error: 'Scan stopped',
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      req.destroy();
      finish({
        ok: false,
        timedOut: true,
        httpStatus: null,
        wsUpgraded: null,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion: null,
        httpVersion: null,
        error: `Timed out after ${timeoutMs}ms`,
      });
    }, timeoutMs);

    signal.addEventListener('abort', onAbort, { once: true });

    req.on('socket', (socket) => {
      socket.once('connect', () => {
        tcpMs = roundMs(process.hrtime.bigint() - startNs);
      });
      socket.once('secureConnect', () => {
        tlsMs = roundMs(process.hrtime.bigint() - startNs);
      });
    });

    req.on('error', (err) => {
      finish({
        ok: false,
        timedOut,
        httpStatus: null,
        wsUpgraded: null,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion: null,
        httpVersion: null,
        error: timedOut
          ? `Timed out after ${timeoutMs}ms`
          : err.message || 'Connection failed',
      });
    });

    req.end();
  });
}

function singleWsProbe(
  ip: string,
  port: number,
  sni: string,
  hostHeader: string,
  wsPath: string,
  timeoutMs: number,
  signal: AbortSignal,
): Promise<SingleProbeOutcome> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({
        ok: false,
        timedOut: false,
        httpStatus: null,
        wsUpgraded: false,
        tcpMs: null,
        tlsMs: null,
        ttfbMs: null,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion: null,
        httpVersion: null,
        error: 'Scan aborted',
      });
      return;
    }

    const startNs = process.hrtime.bigint();
    let tcpMs: number | null = null;
    let tlsMs: number | null = null;
    let ttfbMs: number | null = null;
    let tlsVersion: string | null = null;
    let settled = false;
    let timedOut = false;

    const wsKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto
      .createHash('sha1')
      .update(`${wsKey}${WS_GUID}`)
      .digest('base64');

    const finish = (outcome: SingleProbeOutcome) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      clearTimeout(timer);
      resolve(outcome);
    };

    const req = https.request({
      host: ip,
      port,
      path: wsPath,
      method: 'GET',
      servername: sni,
      headers: {
        Host: hostHeader,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': wsKey,
        'User-Agent': 'luci-app-cfscanner-web/1.0',
      },
      agent: false,
      rejectUnauthorized: true,
    });

    const onAbort = () => {
      req.destroy();
      finish({
        ok: false,
        timedOut: false,
        httpStatus: null,
        wsUpgraded: false,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion,
        httpVersion: null,
        error: 'Scan stopped',
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      req.destroy();
      finish({
        ok: false,
        timedOut: true,
        httpStatus: null,
        wsUpgraded: false,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion,
        httpVersion: null,
        error: `Timed out after ${timeoutMs}ms`,
      });
    }, timeoutMs);

    signal.addEventListener('abort', onAbort, { once: true });

    req.on('socket', (socket) => {
      socket.once('connect', () => {
        tcpMs = roundMs(process.hrtime.bigint() - startNs);
      });
      socket.once('secureConnect', () => {
        tlsMs = roundMs(process.hrtime.bigint() - startNs);
        const tlsSocket = socket as { getProtocol?: () => string | null };
        if (typeof tlsSocket.getProtocol === 'function') {
          tlsVersion = tlsSocket.getProtocol() ?? null;
        }
      });
    });

    req.on('upgrade', (res, socket) => {
      ttfbMs = roundMs(process.hrtime.bigint() - startNs);
      const cfRay = extractHeaderString(res.headers['cf-ray']);
      const accept = extractHeaderString(res.headers['sec-websocket-accept']);
      const validUpgrade = res.statusCode === 101 && accept === expectedAccept;
      socket.destroy();
      finish({
        ok: validUpgrade,
        timedOut: false,
        httpStatus: res.statusCode ?? 101,
        wsUpgraded: validUpgrade,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: extractColoFromCfRay(cfRay),
        loc: null,
        cfRay,
        tlsVersion,
        httpVersion: res.httpVersion ? `http/${res.httpVersion}` : 'http/1.1',
        error: validUpgrade
          ? null
          : 'Invalid Sec-WebSocket-Accept handshake header',
      });
    });

    req.on('response', (res) => {
      ttfbMs = roundMs(process.hrtime.bigint() - startNs);
      const cfRay = extractHeaderString(res.headers['cf-ray']);
      const statusCode = res.statusCode ?? null;
      res.resume();
      finish({
        ok: false,
        timedOut: false,
        httpStatus: statusCode,
        wsUpgraded: false,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: extractColoFromCfRay(cfRay),
        loc: null,
        cfRay,
        tlsVersion,
        httpVersion: res.httpVersion ? `http/${res.httpVersion}` : null,
        error: statusCode ? `HTTP ${statusCode} (no WS upgrade)` : 'No WS upgrade',
      });
    });

    req.on('error', (err) => {
      finish({
        ok: false,
        timedOut,
        httpStatus: null,
        wsUpgraded: false,
        tcpMs,
        tlsMs,
        ttfbMs,
        colo: null,
        loc: null,
        cfRay: null,
        tlsVersion,
        httpVersion: null,
        error: timedOut
          ? `Timed out after ${timeoutMs}ms`
          : err.message || 'Connection failed',
      });
    });

    req.end();
  });
}

async function probeEdgeIp(
  ip: string,
  config: ScanConfig,
  signal: AbortSignal,
): Promise<ProbeResult> {
  const outcomes: SingleProbeOutcome[] = [];
  for (let i = 0; i < config.attempts; i += 1) {
    if (signal.aborted) break;
    const outcome =
      config.probeMode === 'ws'
        ? await singleWsProbe(
            ip,
            config.port,
            config.sni,
            config.hostHeader,
            config.wsPath,
            config.timeoutMs,
            signal,
          )
        : await singleHttpsProbe(
            ip,
            config.port,
            config.sni,
            config.hostHeader,
            config.timeoutMs,
            signal,
          );
    outcomes.push(outcome);
  }

  const okOutcomes = outcomes.filter((o) => o.ok && o.ttfbMs !== null);
  const lastOutcome = outcomes[outcomes.length - 1];

  if (okOutcomes.length === 0) {
    const anyTimeout = outcomes.some((o) => o.timedOut);
    return {
      ip,
      port: config.port,
      status: anyTimeout ? 'timeout' : 'error',
      httpStatus: lastOutcome?.httpStatus ?? null,
      wsUpgraded: lastOutcome?.wsUpgraded ?? null,
      tcpMs: lastOutcome?.tcpMs ?? null,
      tlsMs: lastOutcome?.tlsMs ?? null,
      ttfbMs: lastOutcome?.ttfbMs ?? null,
      avgMs: null,
      minMs: null,
      maxMs: null,
      jitterMs: null,
      colo: lastOutcome?.colo ?? null,
      loc: lastOutcome?.loc ?? null,
      cfRay: lastOutcome?.cfRay ?? null,
      tlsVersion: lastOutcome?.tlsVersion ?? null,
      httpVersion: lastOutcome?.httpVersion ?? null,
      error: lastOutcome?.error ?? 'No response',
      checkedAt: new Date().toISOString(),
    };
  }

  const latencies = okOutcomes.map((o) => o.ttfbMs as number);
  const minMs = Math.min(...latencies);
  const maxMs = Math.max(...latencies);
  const avgMs =
    Math.round((latencies.reduce((a, b) => a + b, 0) / latencies.length) * 10) / 10;
  const jitterMs =
    latencies.length > 1 ? Math.round((maxMs - minMs) * 10) / 10 : 0;
  const best = okOutcomes.reduce((prev, cur) =>
    (cur.ttfbMs ?? Infinity) < (prev.ttfbMs ?? Infinity) ? cur : prev,
  );

  const status: ProbeStatus = avgMs <= config.maxLatencyMs ? 'ok' : 'high_latency';

  return {
    ip,
    port: config.port,
    status,
    httpStatus: best.httpStatus,
    wsUpgraded: best.wsUpgraded,
    tcpMs: best.tcpMs,
    tlsMs: best.tlsMs,
    ttfbMs: best.ttfbMs,
    avgMs,
    minMs,
    maxMs,
    jitterMs,
    colo: best.colo,
    loc: best.loc,
    cfRay: best.cfRay,
    tlsVersion: best.tlsVersion,
    httpVersion: best.httpVersion,
    error: null,
    checkedAt: new Date().toISOString(),
  };
}

function computeSummary(total: number, results: ProbeResult[]): ScanSummary {
  let ok = 0;
  let highLatency = 0;
  let failed = 0;
  let bestLatencyMs: number | null = null;
  const latencies: number[] = [];
  const coloMap = new Map<string, { count: number; totalMs: number }>();

  for (const r of results) {
    if (r.status === 'ok') ok += 1;
    else if (r.status === 'high_latency') highLatency += 1;
    else failed += 1;

    if (r.avgMs !== null && (r.status === 'ok' || r.status === 'high_latency')) {
      latencies.push(r.avgMs);
      if (bestLatencyMs === null || r.avgMs < bestLatencyMs) {
        bestLatencyMs = r.avgMs;
      }
      if (r.colo) {
        const entry = coloMap.get(r.colo) ?? { count: 0, totalMs: 0 };
        entry.count += 1;
        entry.totalMs += r.avgMs;
        coloMap.set(r.colo, entry);
      }
    }
  }

  const avgLatencyMs =
    latencies.length > 0
      ? Math.round((latencies.reduce((a, b) => a + b, 0) / latencies.length) * 10) / 10
      : null;

  const topColos = Array.from(coloMap.entries())
    .map(([colo, v]) => ({
      colo,
      count: v.count,
      avgMs: Math.round((v.totalMs / v.count) * 10) / 10,
    }))
    .sort((a, b) => b.count - a.count || a.avgMs - b.avgMs)
    .slice(0, 6);

  return {
    total,
    completed: results.length,
    ok,
    highLatency,
    failed,
    bestLatencyMs,
    avgLatencyMs,
    topColos,
  };
}

function sortResults(results: ProbeResult[]): ProbeResult[] {
  const rank: Record<ProbeStatus, number> = {
    ok: 0,
    high_latency: 1,
    timeout: 2,
    error: 3,
  };
  return [...results].sort((a, b) => {
    const rd = rank[a.status] - rank[b.status];
    if (rd !== 0) return rd;
    if (a.avgMs !== null && b.avgMs !== null) return a.avgMs - b.avgMs;
    if (a.avgMs !== null) return -1;
    if (b.avgMs !== null) return 1;
    return a.ip.localeCompare(b.ip);
  });
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const num = Number(raw);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.round(num)));
}

const jobs = new Map<string, InternalScanJob>();

function pruneJobs(): void {
  if (jobs.size <= MAX_STORED_SCANS) return;
  const sorted = Array.from(jobs.values()).sort((a, b) =>
    a.session.startedAt.localeCompare(b.session.startedAt),
  );
  while (jobs.size > MAX_STORED_SCANS) {
    const oldest = sorted.shift();
    if (!oldest) break;
    if (oldest.session.status !== 'running') {
      jobs.delete(oldest.session.id);
    }
  }
}

async function runScanJob(job: InternalScanJob, targets: string[]): Promise<void> {
  const { session, controller } = job;
  let nextIndex = 0;

  const worker = async () => {
    while (!controller.signal.aborted) {
      const idx = nextIndex;
      if (idx >= targets.length) break;
      nextIndex += 1;
      const ip = targets[idx];
      const result = await probeEdgeIp(ip, session.config, controller.signal);
      if (controller.signal.aborted && result.error === 'Scan stopped') {
        break;
      }
      session.results.push(result);
      session.summary = computeSummary(targets.length, session.results);
    }
  };

  try {
    const workers = Array.from(
      { length: Math.min(session.config.concurrency, targets.length) },
      () => worker(),
    );
    await Promise.all(workers);
    session.results = sortResults(session.results);
    session.summary = computeSummary(targets.length, session.results);
    session.status = controller.signal.aborted ? 'stopped' : 'completed';
    session.finishedAt = new Date().toISOString();
  } catch (err) {
    session.status = 'error';
    session.error = err instanceof Error ? err.message : 'Unexpected scan failure';
    session.finishedAt = new Date().toISOString();
  }
}

async function createApp(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '128kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', service: 'luci-app-cfscanner' });
  });

  app.get('/api/cidrs', (_req: Request, res: Response) => {
    const list = OFFICIAL_CF_CIDRS.map((item) => {
      const parsed = parseCidr(item.cidr);
      return {
        cidr: parsed?.cidr ?? item.cidr,
        label: item.label,
        ipCount: parsed?.count ?? 0,
        official: true,
      };
    });
    res.json({ cidrs: list });
  });

  app.post('/api/cidrs/validate', (req: Request, res: Response) => {
    const rawCidr = typeof req.body?.cidr === 'string' ? req.body.cidr : '';
    const parsed = parseCidr(rawCidr);
    if (!parsed) {
      res.status(400).json({ valid: false, error: 'Enter a valid IPv4 CIDR (e.g. 104.16.132.0/24).' });
      return;
    }
    if (!isCidrWithinOfficialCloudflare(parsed)) {
      res.status(400).json({
        valid: false,
        error: 'Only IPv4 ranges inside official Cloudflare prefixes are allowed.',
      });
      return;
    }
    res.json({
      valid: true,
      cidr: parsed.cidr,
      ipCount: parsed.count,
    });
  });

  app.post('/api/scan', (req: Request, res: Response) => {
    const rawCidrs: unknown = req.body?.cidrs;
    if (!Array.isArray(rawCidrs) || rawCidrs.length === 0) {
      res.status(400).json({ error: 'Select at least one Cloudflare IPv4 CIDR range.' });
      return;
    }

    const parsedCidrs: ParsedCidr[] = [];
    for (const item of rawCidrs.slice(0, 32)) {
      if (typeof item !== 'string') continue;
      const parsed = parseCidr(item);
      if (!parsed || !isCidrWithinOfficialCloudflare(parsed)) {
        res.status(400).json({
          error: `Rejected CIDR "${String(item)}": only official Cloudflare IPv4 ranges are permitted.`,
        });
        return;
      }
      parsedCidrs.push(parsed);
    }

    if (parsedCidrs.length === 0) {
      res.status(400).json({ error: 'No valid Cloudflare IPv4 CIDR ranges provided.' });
      return;
    }

    const requestedPort = Number(req.body?.port ?? 443);
    if (!ALLOWED_PORTS.has(requestedPort)) {
      res.status(400).json({
        error: 'Port must be one of the supported Cloudflare HTTPS ports (443, 2053, 2083, 2087, 2096, 8443).',
      });
      return;
    }

    const rawProtocol =
      typeof req.body?.protocol === 'string'
        ? req.body.protocol.toLowerCase()
        : 'vless';
    if (!ALLOWED_PROTOCOLS.has(rawProtocol)) {
      res.status(400).json({
        error: 'Protocol must be one of: vless, vmess, trojan.',
      });
      return;
    }
    const protocol = rawProtocol as XrayProtocol;

    const probeMode: ProbeMode = req.body?.probeMode === 'ws' ? 'ws' : 'trace';

    const rawSni =
      typeof req.body?.sni === 'string' ? req.body.sni.trim() : 'cloudflare.com';
    const sni = rawSni || 'cloudflare.com';
    if (!HOSTNAME_RE.test(sni) || sni.length > 253) {
      res.status(400).json({ error: 'Provide a valid DNS hostname for SNI.' });
      return;
    }

    const rawHostHeader =
      typeof req.body?.hostHeader === 'string'
        ? req.body.hostHeader.trim()
        : sni;
    const hostHeader = rawHostHeader || sni;
    if (!HOSTNAME_RE.test(hostHeader) || hostHeader.length > 253) {
      res.status(400).json({ error: 'Provide a valid DNS hostname for Host header.' });
      return;
    }

    const rawWsPath =
      typeof req.body?.wsPath === 'string' ? req.body.wsPath.trim() : '/';
    const wsPath = rawWsPath || '/';
    if (
      wsPath.length > 256 ||
      wsPath.includes('..') ||
      !WS_PATH_RE.test(wsPath)
    ) {
      res.status(400).json({
        error: 'WebSocket path must start with "/" and contain only valid URL path characters.',
      });
      return;
    }

    // Stop any existing running scan before starting a new one
    for (const existing of jobs.values()) {
      if (existing.session.status === 'running') {
        existing.controller.abort();
      }
    }

    const config: ScanConfig = {
      cidrs: parsedCidrs.map((c) => c.cidr),
      protocol,
      probeMode,
      port: requestedPort,
      sni,
      hostHeader,
      wsPath,
      sampleSize: clampInt(req.body?.sampleSize, 24, 1, 100),
      concurrency: clampInt(req.body?.concurrency, 6, 1, 10),
      timeoutMs: clampInt(req.body?.timeoutMs, 2500, 500, 10000),
      maxLatencyMs: clampInt(req.body?.maxLatencyMs, 400, 50, 10000),
      attempts: clampInt(req.body?.attempts, 2, 1, 3),
    };

    const targets = sampleUniqueIps(parsedCidrs, config.sampleSize);
    if (targets.length === 0) {
      res.status(400).json({ error: 'Could not sample target IPs from the selected ranges.' });
      return;
    }

    const id = crypto.randomUUID();
    const session: ScanSession = {
      id,
      status: 'running',
      config,
      startedAt: new Date().toISOString(),
      finishedAt: null,
      results: [],
      summary: computeSummary(targets.length, []),
    };

    const job: InternalScanJob = {
      session,
      controller: new AbortController(),
    };
    jobs.set(id, job);
    pruneJobs();

    void runScanJob(job, targets);

    res.status(201).json(session);
  });

  app.get('/api/scan/:id', (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    const job = jobs.get(id);
    if (!job) {
      res.status(404).json({ error: 'Scan session not found.' });
      return;
    }
    res.json({
      ...job.session,
      results: sortResults(job.session.results),
    });
  });

  app.post('/api/scan/:id/stop', (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    const job = jobs.get(id);
    if (!job) {
      res.status(404).json({ error: 'Scan session not found.' });
      return;
    }
    if (job.session.status === 'running') {
      job.controller.abort();
    }
    res.json({
      ...job.session,
      results: sortResults(job.session.results),
    });
  });

  app.get('/api/scans', (_req: Request, res: Response) => {
    const list = Array.from(jobs.values())
      .map((j) => ({
        ...j.session,
        results: sortResults(j.session.results),
      }))
      .sort((a, b) => b.startedAt.localeCompare(a.startedAt));
    res.json({ scans: list });
  });

  app.delete('/api/scans/:id', (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    const job = jobs.get(id);
    if (!job) {
      res.status(404).json({ error: 'Scan session not found.' });
      return;
    }
    if (job.session.status === 'running') {
      job.controller.abort();
    }
    jobs.delete(id);
    res.json({ deleted: true });
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.join(__dirname, 'dist');

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`luci-app-cfscanner listening on http://${HOST}:${PORT}`);
  });
}

void createApp();
