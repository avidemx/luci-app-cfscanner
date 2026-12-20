import { useMemo, useState } from 'react';
import {
  Activity,
  ArrowUpDown,
  Check,
  Copy,
  Download,
  FileCode2,
  Link2,
  Play,
  SlidersHorizontal,
  Square,
} from 'lucide-react';
import {
  ALLOWED_PORTS,
  XRAY_PROTOCOLS,
  type CidrEntry,
  type ProbeMode,
  type ProbeResult,
  type ProbeStatus,
  type ScanConfig,
  type ScanSession,
} from '../types';
import { buildCsv, buildUciConfig, downloadTextFile } from '../utils/export';
import { buildXrayOutboundJson, parseXrayUri } from '../utils/xray';

interface ScannerViewProps {
  cidrs: CidrEntry[];
  selectedCidrs: string[];
  config: ScanConfig;
  credential: string;
  session: ScanSession | null;
  error: string | null;
  starting: boolean;
  onConfigChange: (next: Partial<ScanConfig>) => void;
  onCredentialChange: (value: string) => void;
  onStartScan: () => void;
  onStopScan: () => void;
  onGoToCidrs: () => void;
}

type SortKey = 'status' | 'avgMs' | 'tlsMs' | 'jitterMs' | 'ip' | 'colo';
type StatusFilter = 'all' | 'reachable' | 'ok' | 'failed';

const STATUS_BADGE: Record<ProbeStatus, { label: string; className: string }> = {
  ok: {
    label: 'Good',
    className: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  },
  high_latency: {
    label: 'Slow',
    className: 'bg-amber-50 text-amber-700 border-amber-200',
  },
  timeout: {
    label: 'Timeout',
    className: 'bg-slate-100 text-slate-600 border-slate-200',
  },
  error: {
    label: 'Error',
    className: 'bg-rose-50 text-rose-700 border-rose-200',
  },
};

function formatMs(val: number | null): string {
  return val === null ? '—' : `${val.toFixed(1)} ms`;
}

export function ScannerView({
  selectedCidrs,
  config,
  credential,
  session,
  error,
  starting,
  onConfigChange,
  onCredentialChange,
  onStartScan,
  onStopScan,
  onGoToCidrs,
}: ScannerViewProps) {
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [coloFilter, setColoFilter] = useState<string>('all');
  const [sortKey, setSortKey] = useState<SortKey>('avgMs');
  const [sortAsc, setSortAsc] = useState(true);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [copiedJsonIp, setCopiedJsonIp] = useState<string | null>(null);
  const [copiedBest, setCopiedBest] = useState(false);

  const [uriInput, setUriInput] = useState('');
  const [uriNotice, setUriNotice] = useState<{
    kind: 'success' | 'warning' | 'error';
    text: string;
  } | null>(null);

  const isRunning = session?.status === 'running';
  const progressPct =
    session && session.summary.total > 0
      ? Math.round((session.summary.completed / session.summary.total) * 100)
      : 0;

  const availableColos = useMemo(() => {
    if (!session) return [];
    const set = new Set<string>();
    for (const r of session.results) {
      if (r.colo) set.add(r.colo);
    }
    return Array.from(set).sort();
  }, [session]);

  const filteredResults = useMemo<ProbeResult[]>(() => {
    if (!session) return [];
    const filtered = session.results.filter((r) => {
      if (statusFilter === 'ok' && r.status !== 'ok') return false;
      if (
        statusFilter === 'reachable' &&
        r.status !== 'ok' &&
        r.status !== 'high_latency'
      ) {
        return false;
      }
      if (
        statusFilter === 'failed' &&
        r.status !== 'timeout' &&
        r.status !== 'error'
      ) {
        return false;
      }
      if (coloFilter !== 'all' && r.colo !== coloFilter) return false;
      return true;
    });

    const rank: Record<ProbeStatus, number> = {
      ok: 0,
      high_latency: 1,
      timeout: 2,
      error: 3,
    };

    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'status') {
        cmp = rank[a.status] - rank[b.status];
      } else if (sortKey === 'ip') {
        cmp = a.ip.localeCompare(b.ip);
      } else if (sortKey === 'colo') {
        cmp = (a.colo ?? 'ZZZ').localeCompare(b.colo ?? 'ZZZ');
      } else {
        const av = a[sortKey] ?? Number.POSITIVE_INFINITY;
        const bv = b[sortKey] ?? Number.POSITIVE_INFINITY;
        cmp = av - bv;
      }
      return sortAsc ? cmp : -cmp;
    });
  }, [session, statusFilter, coloFilter, sortKey, sortAsc]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortAsc((prev) => !prev);
    } else {
      setSortKey(key);
      setSortAsc(true);
    }
  };

  const handleImportUri = () => {
    const parsed = parseXrayUri(uriInput);
    if (parsed.error || !parsed.profile) {
      setUriNotice({
        kind: 'error',
        text: parsed.error ?? 'Failed to import link.',
      });
      return;
    }

    onConfigChange({
      protocol: parsed.profile.protocol ?? config.protocol,
      probeMode: parsed.probeMode ?? config.probeMode,
      sni: parsed.profile.sni ?? config.sni,
      hostHeader: parsed.profile.hostHeader ?? config.hostHeader,
      port: parsed.profile.port ?? config.port,
      wsPath: parsed.profile.wsPath ?? config.wsPath,
    });
    if (parsed.profile.credential !== undefined) {
      onCredentialChange(parsed.profile.credential);
    }

    const labelPart = parsed.profile.label ? ` (${parsed.profile.label})` : '';
    if (parsed.warning) {
      setUriNotice({
        kind: 'warning',
        text: `Imported ${parsed.profile.protocol?.toUpperCase()}${labelPart}. ${parsed.warning}`,
      });
    } else {
      setUriNotice({
        kind: 'success',
        text: `Imported ${parsed.profile.protocol?.toUpperCase()}${labelPart} · credentials stay in this browser for Xray JSON export only.`,
      });
    }
  };

  const handleCopyIp = async (ip: string) => {
    try {
      await navigator.clipboard.writeText(ip);
      setCopiedIp(ip);
      setTimeout(() => setCopiedIp((cur) => (cur === ip ? null : cur)), 1500);
    } catch {
      // Clipboard may be blocked
    }
  };

  const handleCopyXrayJson = async (ip: string, port: number) => {
    const activeCfg = session?.config ?? config;
    const json = buildXrayOutboundJson(
      {
        protocol: activeCfg.protocol,
        sni: activeCfg.sni,
        hostHeader: activeCfg.hostHeader,
        port,
        wsPath: activeCfg.wsPath,
        credential,
        label: '',
      },
      ip,
      port,
      activeCfg.sni,
      activeCfg.hostHeader,
      activeCfg.wsPath,
    );
    try {
      await navigator.clipboard.writeText(json);
      setCopiedJsonIp(ip);
      setTimeout(() => setCopiedJsonIp((cur) => (cur === ip ? null : cur)), 1600);
    } catch {
      downloadTextFile(
        `xray-${activeCfg.protocol}-${ip}.json`,
        json,
        'application/json;charset=utf-8',
      );
    }
  };

  const handleCopyTopIps = async () => {
    if (!session) return;
    const top = session.results
      .filter((r) => r.status === 'ok' || r.status === 'high_latency')
      .slice(0, 10)
      .map((r) => r.ip)
      .join('\n');
    if (!top) return;
    try {
      await navigator.clipboard.writeText(top);
      setCopiedBest(true);
      setTimeout(() => setCopiedBest(false), 1800);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  const handleExportCsv = () => {
    if (!session) return;
    downloadTextFile(
      `cfscanner-${session.config.protocol}-${session.id.slice(0, 8)}.csv`,
      buildCsv(session.results),
      'text/csv;charset=utf-8',
    );
  };

  const handleExportUci = () => {
    if (!session) return;
    downloadTextFile(
      'cfscanner.uci',
      buildUciConfig(session),
      'text/plain;charset=utf-8',
    );
  };

  return (
    <div className="space-y-5">
      {/* Xray Protocol & URI Import */}
      <section className="rounded border border-slate-300 bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-[#0066cc]" />
            <h2 className="text-sm font-semibold text-slate-800">
              Xray Profile (VLESS / VMess / Trojan)
            </h2>
          </div>
          <div className="inline-flex rounded border border-slate-300 bg-white p-0.5 text-xs">
            {XRAY_PROTOCOLS.map((proto) => {
              const active = config.protocol === proto.value;
              return (
                <button
                  key={proto.value}
                  type="button"
                  disabled={isRunning}
                  onClick={() => onConfigChange({ protocol: proto.value })}
                  className={`rounded px-2.5 py-1 font-medium transition-colors ${
                    active
                      ? 'bg-[#0066cc] text-white'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                  } disabled:opacity-50`}
                >
                  {proto.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={uriInput}
              onChange={(e) => setUriInput(e.target.value)}
              disabled={isRunning}
              placeholder="Paste vless://, vmess://, or trojan:// link to auto-fill SNI, Host, Port & WS Path"
              className="min-w-[260px] flex-1 rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
            />
            <button
              type="button"
              onClick={handleImportUri}
              disabled={isRunning}
              className="rounded border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-200 disabled:opacity-50"
            >
              Parse Link
            </button>
          </div>

          {uriNotice && (
            <div
              className={`rounded border px-3 py-1.5 text-xs ${
                uriNotice.kind === 'error'
                  ? 'border-rose-200 bg-rose-50 text-rose-700'
                  : uriNotice.kind === 'warning'
                    ? 'border-amber-200 bg-amber-50 text-amber-800'
                    : 'border-emerald-200 bg-emerald-50 text-emerald-700'
              }`}
            >
              {uriNotice.text}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700">
                Probe Mode
              </span>
              <select
                value={config.probeMode}
                onChange={(e) =>
                  onConfigChange({ probeMode: e.target.value as ProbeMode })
                }
                disabled={isRunning}
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
              >
                <option value="trace">Cloudflare Trace (/cdn-cgi/trace)</option>
                <option value="ws">WS + TLS Handshake (HTTP 101)</option>
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700">
                Host Header
              </span>
              <input
                type="text"
                value={config.hostHeader}
                onChange={(e) =>
                  onConfigChange({ hostHeader: e.target.value })
                }
                disabled={isRunning}
                placeholder="cloudflare.com"
                className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700">
                WebSocket Path
              </span>
              <input
                type="text"
                value={config.wsPath}
                onChange={(e) => onConfigChange({ wsPath: e.target.value })}
                disabled={isRunning}
                placeholder="/ws"
                className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700">
                {config.protocol === 'trojan' ? 'Password' : 'UUID'}{' '}
                <span className="font-normal text-slate-400">(export only)</span>
              </span>
              <input
                type="password"
                value={credential}
                onChange={(e) => onCredentialChange(e.target.value)}
                placeholder={
                  config.protocol === 'trojan'
                    ? 'Optional for Xray JSON'
                    : 'Optional for Xray JSON'
                }
                className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-800 focus:border-[#0066cc] focus:outline-none"
              />
            </label>
          </div>
        </div>
      </section>

      {/* Configuration Card */}
      <section className="rounded border border-slate-300 bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-[#0066cc]" />
            <h2 className="text-sm font-semibold text-slate-800">
              Scan Configuration
            </h2>
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-600">
            <span>
              Selected CIDRs:{' '}
              <strong className="font-semibold text-slate-900">
                {selectedCidrs.length}
              </strong>
            </span>
            <button
              type="button"
              onClick={onGoToCidrs}
              className="text-[#0066cc] underline-offset-2 hover:underline"
            >
              Manage ranges
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 p-4 sm:grid-cols-2 lg:grid-cols-3">
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700">
              TLS SNI
            </span>
            <input
              type="text"
              value={config.sni}
              onChange={(e) => onConfigChange({ sni: e.target.value })}
              disabled={isRunning}
              placeholder="cloudflare.com"
              className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700">
              HTTPS Port
            </span>
            <select
              value={config.port}
              onChange={(e) => onConfigChange({ port: Number(e.target.value) })}
              disabled={isRunning}
              className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
            >
              {ALLOWED_PORTS.map((port) => (
                <option key={port} value={port}>
                  {port} (HTTPS)
                </option>
              ))}
            </select>
          </label>

          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700">
              Sample IPs (1–100)
            </span>
            <input
              type="number"
              min={1}
              max={100}
              value={config.sampleSize}
              onChange={(e) =>
                onConfigChange({ sampleSize: Number(e.target.value) })
              }
              disabled={isRunning}
              className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-800 tabular-nums focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700">
              Concurrency (1–10)
            </span>
            <input
              type="number"
              min={1}
              max={10}
              value={config.concurrency}
              onChange={(e) =>
                onConfigChange({ concurrency: Number(e.target.value) })
              }
              disabled={isRunning}
              className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-800 tabular-nums focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700">
              Timeout (ms)
            </span>
            <input
              type="number"
              min={500}
              max={10000}
              step={250}
              value={config.timeoutMs}
              onChange={(e) =>
                onConfigChange({ timeoutMs: Number(e.target.value) })
              }
              disabled={isRunning}
              className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-800 tabular-nums focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
            />
          </label>

          <div className="grid grid-cols-2 gap-3">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700">
                Max Latency (ms)
              </span>
              <input
                type="number"
                min={50}
                max={10000}
                step={50}
                value={config.maxLatencyMs}
                onChange={(e) =>
                  onConfigChange({ maxLatencyMs: Number(e.target.value) })
                }
                disabled={isRunning}
                className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-800 tabular-nums focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700">
                Probes / IP
              </span>
              <select
                value={config.attempts}
                onChange={(e) =>
                  onConfigChange({ attempts: Number(e.target.value) })
                }
                disabled={isRunning}
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-sm text-slate-800 focus:border-[#0066cc] focus:outline-none disabled:bg-slate-100"
              >
                <option value={1}>1×</option>
                <option value={2}>2×</option>
                <option value={3}>3×</option>
              </select>
            </label>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-4 py-3">
          <div className="text-xs text-slate-600">
            {config.probeMode === 'ws' ? (
              <>
                Real WS+TLS upgrade check to{' '}
                <code className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[11px] text-slate-800">
                  {config.wsPath || '/'}
                </code>{' '}
                (full encrypted Xray payload test requires native{' '}
                <code className="rounded bg-slate-200/70 px-1 py-0.5 font-mono text-[11px] text-slate-800">
                  xray
                </code>{' '}
                on OpenWrt).
              </>
            ) : (
              <>
                Probes real Cloudflare edge IPs over HTTPS via{' '}
                <code className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[11px] text-slate-800">
                  /cdn-cgi/trace
                </code>
                .
              </>
            )}
          </div>
          <div className="flex items-center gap-2">
            {isRunning ? (
              <button
                type="button"
                onClick={onStopScan}
                className="inline-flex items-center gap-1.5 rounded border border-rose-600 bg-rose-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-rose-700"
              >
                <Square className="h-3.5 w-3.5 fill-current" />
                Stop Scan
              </button>
            ) : (
              <button
                type="button"
                onClick={onStartScan}
                disabled={starting || selectedCidrs.length === 0}
                className="inline-flex items-center gap-1.5 rounded border border-[#0055aa] bg-[#0066cc] px-4 py-1.5 text-sm font-medium text-white hover:bg-[#0055aa] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                {starting ? 'Starting...' : 'Start Scan'}
              </button>
            )}
          </div>
        </div>
      </section>

      {error && (
        <div className="rounded border border-rose-300 bg-rose-50 px-4 py-2.5 text-sm text-rose-800">
          {error}
        </div>
      )}

      {/* Progress & Summary */}
      {session && (
        <section className="rounded border border-slate-300 bg-white shadow-xs">
          <div className="border-b border-slate-200 px-4 py-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-800">
                <Activity className="h-4 w-4 text-[#0066cc]" />
                <span>
                  {session.status === 'running'
                    ? 'Scanning Cloudflare Edge...'
                    : session.status === 'completed'
                      ? 'Scan Complete'
                      : session.status === 'stopped'
                        ? 'Scan Stopped'
                        : 'Scan Error'}
                </span>
                <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-normal uppercase text-slate-600">
                  {session.config.protocol ?? 'vless'} ·{' '}
                  {session.config.probeMode === 'ws' ? 'WS+TLS' : 'Trace'}
                </span>
              </div>
              <span className="font-mono text-xs text-slate-600 tabular-nums">
                {session.summary.completed} / {session.summary.total} IPs (
                {progressPct}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded bg-slate-200">
              <div
                className={`h-full transition-all duration-200 ${
                  session.status === 'stopped'
                    ? 'bg-amber-500'
                    : session.status === 'error'
                      ? 'bg-rose-500'
                      : 'bg-[#0066cc]'
                }`}
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 divide-x divide-y divide-slate-200 sm:grid-cols-4 sm:divide-y-0">
            <div className="px-4 py-3">
              <div className="text-xs text-slate-500">Good IPs</div>
              <div className="mt-0.5 font-mono text-xl font-semibold text-emerald-700 tabular-nums">
                {session.summary.ok}
              </div>
            </div>
            <div className="px-4 py-3">
              <div className="text-xs text-slate-500">Slow / Failed</div>
              <div className="mt-0.5 font-mono text-xl font-semibold text-slate-800 tabular-nums">
                {session.summary.highLatency}{' '}
                <span className="text-sm font-normal text-slate-400">
                  / {session.summary.failed}
                </span>
              </div>
            </div>
            <div className="px-4 py-3">
              <div className="text-xs text-slate-500">Best Latency</div>
              <div className="mt-0.5 font-mono text-xl font-semibold text-[#0066cc] tabular-nums">
                {formatMs(session.summary.bestLatencyMs)}
              </div>
            </div>
            <div className="px-4 py-3">
              <div className="text-xs text-slate-500">Avg Latency</div>
              <div className="mt-0.5 font-mono text-xl font-semibold text-slate-800 tabular-nums">
                {formatMs(session.summary.avgLatencyMs)}
              </div>
            </div>
          </div>

          {session.summary.topColos.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-xs">
              <span className="font-medium text-slate-600">Edge PoPs:</span>
              {session.summary.topColos.map((c) => (
                <button
                  key={c.colo}
                  type="button"
                  onClick={() =>
                    setColoFilter((cur) => (cur === c.colo ? 'all' : c.colo))
                  }
                  className={`rounded border px-2 py-0.5 font-mono tabular-nums ${
                    coloFilter === c.colo
                      ? 'border-[#0066cc] bg-[#0066cc] text-white'
                      : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  {c.colo} ({c.count}) · {c.avgMs.toFixed(0)}ms
                </button>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Results Table */}
      <section className="rounded border border-slate-300 bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-slate-800">
              Edge IP Results
            </h2>
            {session && (
              <div className="flex items-center gap-1.5 text-xs">
                <select
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(e.target.value as StatusFilter)
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-700"
                >
                  <option value="all">All statuses</option>
                  <option value="reachable">Reachable only</option>
                  <option value="ok">Good only</option>
                  <option value="failed">Timeout / Error</option>
                </select>
                {availableColos.length > 0 && (
                  <select
                    value={coloFilter}
                    onChange={(e) => setColoFilter(e.target.value)}
                    className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-700"
                  >
                    <option value="all">All PoPs</option>
                    {availableColos.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            )}
          </div>

          {session && session.results.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleCopyTopIps}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
              >
                {copiedBest ? (
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedBest ? 'Copied' : 'Copy Top 10'}
              </button>
              <button
                type="button"
                onClick={handleExportCsv}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
              >
                <Download className="h-3.5 w-3.5" />
                CSV
              </button>
              <button
                type="button"
                onClick={handleExportUci}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
              >
                <Download className="h-3.5 w-3.5" />
                UCI
              </button>
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          {!session || filteredResults.length === 0 ? (
            <div className="px-4 py-10 text-center text-sm text-slate-500">
              {!session
                ? 'Select a protocol (VLESS, VMess, or Trojan), optionally paste your share link, and click Start Scan.'
                : isRunning
                  ? 'Waiting for first HTTPS responses...'
                  : 'No results match the current filter.'}
            </div>
          ) : (
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                  <th className="px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleSort('ip')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      IP Address
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleSort('status')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      Status
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('avgMs')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      Avg TTFB
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('tlsMs')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      TLS
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('jitterMs')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      Jitter
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => handleSort('colo')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      PoP / Loc
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">Detail</th>
                  <th className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono">
                {filteredResults.map((r) => {
                  const badge = STATUS_BADGE[r.status];
                  const detailText = r.error
                    ? r.error
                    : r.wsUpgraded
                      ? `101 WS · ${r.tlsVersion ?? 'TLS'}`
                      : r.tlsVersion ?? '—';
                  return (
                    <tr key={r.ip} className="hover:bg-slate-50">
                      <td className="px-3 py-2 font-medium text-slate-900">
                        {r.ip}
                        <span className="ml-1 text-[11px] font-normal text-slate-400">
                          :{r.port}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-sans">
                        <span
                          className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-medium ${badge.className}`}
                        >
                          {badge.label}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right font-semibold text-slate-800 tabular-nums">
                        {formatMs(r.avgMs)}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-600 tabular-nums">
                        {formatMs(r.tlsMs)}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-600 tabular-nums">
                        {formatMs(r.jitterMs)}
                      </td>
                      <td className="px-3 py-2 text-slate-700">
                        {r.colo ? (
                          <>
                            {r.colo}
                            {r.loc ? (
                              <span className="ml-1 text-slate-400">
                                ({r.loc})
                              </span>
                            ) : null}
                          </>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="max-w-[200px] truncate px-3 py-2 font-sans text-slate-500">
                        {detailText}
                      </td>
                      <td className="px-3 py-2 text-right font-sans">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => handleCopyIp(r.ip)}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-100"
                          >
                            {copiedIp === r.ip ? (
                              <Check className="h-3 w-3 text-emerald-600" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                            {copiedIp === r.ip ? 'Copied' : 'IP'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleCopyXrayJson(r.ip, r.port)}
                            title="Copy Xray outbound JSON"
                            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-100"
                          >
                            {copiedJsonIp === r.ip ? (
                              <Check className="h-3 w-3 text-emerald-600" />
                            ) : (
                              <FileCode2 className="h-3 w-3" />
                            )}
                            {copiedJsonIp === r.ip ? 'JSON' : 'Xray'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
