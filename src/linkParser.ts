import type { ScannerNetwork, ScannerProtocol, ScannerSecurity } from './types.js';

export interface ParsedProtocolLink {
  name: string;
  protocol: ScannerProtocol;
  network: ScannerNetwork;
  security: ScannerSecurity;
  uuid: string;
  host: string;
  sni: string;
  port: string;
  path: string;
}

const IPV4_OR_IPV6_REGEX = /^(\d{1,3}\.){3}\d{1,3}$|:/;

function isIpLiteral(value: string): boolean {
  return IPV4_OR_IPV6_REGEX.test(value.trim());
}

function decodeBase64Utf8(encoded: string): string {
  const cleaned = encoded.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  const padded = cleaned + '='.repeat((4 - (cleaned.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function normalizeLinkNetwork(raw: unknown, fallback: ScannerNetwork): { ok: true; value: ScannerNetwork } | { ok: false; message: string } {
  const val = String(raw ?? '').trim().toLowerCase();
  if (!val) return { ok: true, value: fallback };
  if (val === 'ws' || val === 'websocket') return { ok: true, value: 'ws' };
  if (val === 'grpc') return { ok: true, value: 'grpc' };
  if (val === 'httpupgrade') return { ok: true, value: 'httpupgrade' };
  return {
    ok: false,
    message: `Unsupported transport "${val}". Supported transports: ws, grpc, httpupgrade.`,
  };
}

function normalizeLinkSecurity(raw: unknown, fallback: ScannerSecurity): { ok: true; value: ScannerSecurity } | { ok: false; message: string } {
  const val = String(raw ?? '').trim().toLowerCase();
  if (!val) return { ok: true, value: fallback };
  if (val === 'tls') return { ok: true, value: 'tls' };
  if (val === 'none') return { ok: true, value: 'none' };
  return {
    ok: false,
    message: `Unsupported security "${val}". Supported security modes: tls, none.`,
  };
}

function normalizeLinkPath(network: ScannerNetwork, rawPath: string): string {
  const trimmed = rawPath.trim();
  if (network === 'grpc') return trimmed.replace(/^\/+/, '');
  if (!trimmed) return '/';
  return trimmed.startsWith('/') ? trimmed : '/' + trimmed;
}

export function parseProtocolLink(
  rawInput: string
): { ok: true; data: ParsedProtocolLink } | { ok: false; message: string } {
  const raw = String(rawInput ?? '').trim();
  if (!raw) {
    return { ok: false, message: 'Paste a vmess://, vless://, or trojan:// link first.' };
  }

  const lower = raw.toLowerCase();
  if (lower.startsWith('vmess://')) {
    const payload = raw.slice('vmess://'.length).trim();
    if (!payload) {
      return { ok: false, message: 'VMess link is empty.' };
    }
    let obj: Record<string, unknown>;
    try {
      const jsonText = decodeBase64Utf8(payload);
      obj = JSON.parse(jsonText) as Record<string, unknown>;
    } catch {
      return { ok: false, message: 'Invalid VMess base64 JSON payload.' };
    }
    if (!obj || typeof obj !== 'object') {
      return { ok: false, message: 'Invalid VMess link configuration.' };
    }

    const netRes = normalizeLinkNetwork(obj.net, 'ws');
    if (!netRes.ok) return netRes;
    const secRes = normalizeLinkSecurity(obj.tls, 'none');
    if (!secRes.ok) return secRes;

    const add = String(obj.add ?? '').trim();
    const rawHost = String(obj.host ?? '').trim();
    const rawSni = String(obj.sni ?? '').trim();
    const uuid = String(obj.id ?? '').trim();
    const port = String(obj.port ?? '').trim() || (secRes.value === 'tls' ? '443' : '80');

    const host = rawHost || rawSni || add;
    let sni = rawSni;
    if (!sni && secRes.value === 'tls' && add && !isIpLiteral(add) && add !== host) {
      sni = add;
    }

    const path = normalizeLinkPath(netRes.value, String(obj.path ?? ''));
    const name = String(obj.ps ?? '').trim() || `VMESS ${host || add}:${port}`;

    return {
      ok: true,
      data: {
        name: name.slice(0, 64),
        protocol: 'vmess',
        network: netRes.value,
        security: secRes.value,
        uuid,
        host,
        sni,
        port,
        path,
      },
    };
  }

  if (lower.startsWith('vless://') || lower.startsWith('trojan://')) {
    const protocol: ScannerProtocol = lower.startsWith('trojan://') ? 'trojan' : 'vless';
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(raw);
    } catch {
      return { ok: false, message: `Invalid ${protocol.toUpperCase()} share link URL.` };
    }

    const uuid = decodeURIComponent(parsedUrl.username || '').trim();
    const addr = parsedUrl.hostname.replace(/^\[|\]$/g, '').trim();
    const defaultSecurity: ScannerSecurity = protocol === 'trojan' ? 'tls' : 'none';
    const secRes = normalizeLinkSecurity(parsedUrl.searchParams.get('security'), defaultSecurity);
    if (!secRes.ok) return secRes;

    const netRes = normalizeLinkNetwork(
      parsedUrl.searchParams.get('type') ?? parsedUrl.searchParams.get('net'),
      'ws'
    );
    if (!netRes.ok) return netRes;

    const port = parsedUrl.port.trim() || (secRes.value === 'tls' ? '443' : '80');
    const queryHost = (parsedUrl.searchParams.get('host') ?? '').trim();
    const querySni = (parsedUrl.searchParams.get('sni') ?? parsedUrl.searchParams.get('peer') ?? '').trim();

    const host = queryHost || querySni || addr;
    let sni = querySni;
    if (!sni && secRes.value === 'tls' && addr && !isIpLiteral(addr) && addr !== host) {
      sni = addr;
    }

    const rawPathParam =
      netRes.value === 'grpc'
        ? parsedUrl.searchParams.get('serviceName') ?? parsedUrl.searchParams.get('path') ?? ''
        : parsedUrl.searchParams.get('path') ?? '';
    const path = normalizeLinkPath(netRes.value, rawPathParam);

    let remark = '';
    if (parsedUrl.hash && parsedUrl.hash.length > 1) {
      try {
        remark = decodeURIComponent(parsedUrl.hash.slice(1)).trim();
      } catch {
        remark = parsedUrl.hash.slice(1).trim();
      }
    }
    const name = remark || `${protocol.toUpperCase()} ${host || addr}:${port}`;

    return {
      ok: true,
      data: {
        name: name.slice(0, 64),
        protocol,
        network: netRes.value,
        security: secRes.value,
        uuid,
        host,
        sni,
        port,
        path,
      },
    };
  }

  return {
    ok: false,
    message: 'Unsupported link scheme. Use a vmess://, vless://, or trojan:// link.',
  };
}
