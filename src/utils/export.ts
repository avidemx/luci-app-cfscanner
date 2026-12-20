import type { ProbeResult, ScanSession } from '../types';

function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const str = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (safe.includes(',') || safe.includes('"') || safe.includes('\n')) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function buildCsv(results: ProbeResult[]): string {
  const header = [
    'IP',
    'Port',
    'Status',
    'HTTP',
    'WS Upgraded',
    'Avg Latency (ms)',
    'Min (ms)',
    'Max (ms)',
    'Jitter (ms)',
    'TCP (ms)',
    'TLS (ms)',
    'Colo',
    'Country',
    'CF-Ray',
    'TLS Version',
    'Error',
  ];
  const rows = results.map((r) => [
    r.ip,
    r.port,
    r.status,
    r.httpStatus,
    r.wsUpgraded === null ? '' : r.wsUpgraded ? 'yes' : 'no',
    r.avgMs,
    r.minMs,
    r.maxMs,
    r.jitterMs,
    r.tcpMs,
    r.tlsMs,
    r.colo,
    r.loc,
    r.cfRay,
    r.tlsVersion,
    r.error,
  ]);
  return [header, ...rows]
    .map((line) => line.map((cell) => escapeCsvCell(cell)).join(','))
    .join('\n');
}

export function buildUciConfig(session: ScanSession): string {
  const best = session.results
    .filter((r) => r.status === 'ok' || r.status === 'high_latency')
    .slice(0, 5);

  const lines = [
    '# Generated from luci-app-cfscanner web scan',
    `# Scan timestamp: ${session.startedAt}`,
    "config cfscanner 'main'",
    "\toption enabled '1'",
    `\toption protocol '${session.config.protocol ?? 'vless'}'`,
    `\toption probe_mode '${session.config.probeMode ?? 'trace'}'`,
    `\toption port '${session.config.port}'`,
    `\toption sni '${session.config.sni}'`,
    `\toption host_header '${session.config.hostHeader ?? session.config.sni}'`,
    `\toption ws_path '${session.config.wsPath ?? '/'}'`,
    `\toption max_latency_ms '${session.config.maxLatencyMs}'`,
    `\toption timeout_ms '${session.config.timeoutMs}'`,
    `\toption concurrency '${session.config.concurrency}'`,
  ];

  for (const cidr of session.config.cidrs) {
    lines.push(`\tlist cidr '${cidr}'`);
  }

  lines.push('');
  lines.push("config results 'latest'");
  for (const entry of best) {
    lines.push(
      `\tlist edge_ip '${entry.ip}' # ${entry.avgMs ?? '?'}ms ${entry.colo ?? ''}`.trimEnd(),
    );
  }

  return `${lines.join('\n')}\n`;
}

export function downloadTextFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
