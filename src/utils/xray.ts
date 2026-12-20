import type { ProbeMode, XrayProtocol } from '../types';

export interface XrayProfile {
  protocol: XrayProtocol;
  sni: string;
  hostHeader: string;
  port: number;
  wsPath: string;
  credential: string;
  label: string;
}

function decodeBase64Flexible(input: string): string {
  const cleaned = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padded = cleaned + '='.repeat((4 - (cleaned.length % 4)) % 4);
  return atob(padded);
}

function safePort(raw: string | number | undefined, fallback = 443): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  const allowed = [443, 2053, 2083, 2087, 2096, 8443];
  return allowed.includes(n) ? n : fallback;
}

function normalizePath(raw: string | null | undefined): string {
  if (!raw) return '/';
  const trimmed = raw.trim();
  if (!trimmed) return '/';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

export function parseXrayUri(rawUri: string): {
  profile?: Partial<XrayProfile>;
  probeMode?: ProbeMode;
  warning?: string;
  error?: string;
} {
  const trimmed = rawUri.trim();
  if (!trimmed) {
    return { error: 'Paste a vless://, vmess://, or trojan:// link first.' };
  }

  const lower = trimmed.toLowerCase();

  try {
    if (lower.startsWith('vmess://')) {
      const encoded = trimmed.slice('vmess://'.length);
      const jsonText = decodeBase64Flexible(encoded);
      const data = JSON.parse(jsonText) as Record<string, unknown>;
      const rawHost = typeof data.host === 'string' ? data.host.trim() : '';
      const rawSni = typeof data.sni === 'string' ? data.sni.trim() : '';
      const rawAdd = typeof data.add === 'string' ? data.add.trim() : '';
      const sni = rawSni || rawHost || rawAdd;
      const hostHeader = rawHost || rawSni || rawAdd;
      const net = typeof data.net === 'string' ? data.net.toLowerCase() : 'ws';
      const warning =
        net !== 'ws'
          ? `Imported transport "${net}". Live browser/server probing uses WebSocket TLS or Cloudflare Trace.`
          : undefined;

      return {
        profile: {
          protocol: 'vmess',
          sni,
          hostHeader,
          port: safePort(data.port as string | number | undefined, 443),
          wsPath: normalizePath(typeof data.path === 'string' ? data.path : '/'),
          credential: typeof data.id === 'string' ? data.id.trim() : '',
          label: typeof data.ps === 'string' ? data.ps.trim() : '',
        },
        probeMode: net === 'ws' ? 'ws' : 'trace',
        warning,
      };
    }

    if (lower.startsWith('vless://') || lower.startsWith('trojan://')) {
      const protocol: XrayProtocol = lower.startsWith('vless://')
        ? 'vless'
        : 'trojan';
      const url = new URL(trimmed);
      const params = url.searchParams;
      const credential = decodeURIComponent(url.username || '');
      const rawSni = (params.get('sni') ?? '').trim();
      const rawHost = (params.get('host') ?? '').trim();
      const fallbackHost = url.hostname;
      const sni = rawSni || rawHost || fallbackHost;
      const hostHeader = rawHost || rawSni || fallbackHost;
      const transport = (params.get('type') ?? 'ws').toLowerCase();
      const warning =
        transport !== 'ws'
          ? `Imported transport "${transport}". Live probing supports WebSocket TLS or Cloudflare Trace.`
          : undefined;

      return {
        profile: {
          protocol,
          sni,
          hostHeader,
          port: safePort(url.port || '443', 443),
          wsPath: normalizePath(params.get('path') ?? '/'),
          credential,
          label: url.hash ? decodeURIComponent(url.hash.slice(1)) : '',
        },
        probeMode: transport === 'ws' ? 'ws' : 'trace',
        warning,
      };
    }

    return {
      error: 'Unsupported scheme. Use vless://, vmess://, or trojan://.',
    };
  } catch {
    return {
      error: 'Could not parse the share link. Check its format and try again.',
    };
  }
}

export function buildXrayOutboundJson(
  profile: XrayProfile,
  edgeIp: string,
  port: number,
  sni: string,
  hostHeader: string,
  wsPath: string,
): string {
  const effectiveSni = sni.trim() || hostHeader.trim() || edgeIp;
  const effectiveHost = hostHeader.trim() || effectiveSni;
  const effectivePath = normalizePath(wsPath);
  const credential =
    profile.credential.trim() ||
    (profile.protocol === 'trojan' ? '<YOUR_PASSWORD>' : '<YOUR_UUID>');

  let settings: Record<string, unknown>;
  if (profile.protocol === 'trojan') {
    settings = {
      servers: [
        {
          address: edgeIp,
          port,
          password: credential,
        },
      ],
    };
  } else if (profile.protocol === 'vmess') {
    settings = {
      vnext: [
        {
          address: edgeIp,
          port,
          users: [
            {
              id: credential,
              alterId: 0,
              security: 'auto',
            },
          ],
        },
      ],
    };
  } else {
    settings = {
      vnext: [
        {
          address: edgeIp,
          port,
          users: [
            {
              id: credential,
              encryption: 'none',
            },
          ],
        },
      ],
    };
  }

  const outbound = {
    tag: `cf-${profile.protocol}-${edgeIp}`,
    protocol: profile.protocol,
    settings,
    streamSettings: {
      network: 'ws',
      security: 'tls',
      tlsSettings: {
        serverName: effectiveSni,
        allowInsecure: false,
      },
      wsSettings: {
        path: effectivePath,
        headers: {
          Host: effectiveHost,
        },
      },
    },
  };

  return JSON.stringify(outbound, null, 2);
}
