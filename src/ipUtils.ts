import net from 'node:net';

export interface CidrRange {
  start: number;
  count: number;
  cidr: string;
}

export function ipv4ToUint32(ip: string): number {
  const parts = ip.split('.').map((p) => Number(p));
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function uint32ToIpv4(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

export function parseSubnetEntry(raw: string): { type: 'ipv4-cidr'; range: CidrRange } | { type: 'single'; ip: string } | null {
  const entry = raw.trim();
  if (!entry || entry.startsWith('#')) return null;

  if (entry.includes('/')) {
    const [ipPart, maskPart] = entry.split('/');
    if (!ipPart || maskPart === undefined || !/^\d+$/.test(maskPart)) {
      return null;
    }
    const mask = Number(maskPart);
    if (net.isIPv4(ipPart) && mask >= 0 && mask <= 32) {
      const hostBits = 32 - mask;
      const count = hostBits >= 32 ? 0x100000000 : 2 ** hostBits;
      const maskInt = hostBits === 32 ? 0 : (0xffffffff << hostBits) >>> 0;
      const start = (ipv4ToUint32(ipPart) & maskInt) >>> 0;
      return { type: 'ipv4-cidr', range: { start, count, cidr: entry } };
    }
    return null;
  }

  if (net.isIP(entry) !== 0) {
    return { type: 'single', ip: entry };
  }

  return null;
}

export interface ParsedSubnets {
  totalIps: number;
  entries: Array<{ type: 'ipv4-cidr'; range: CidrRange } | { type: 'single'; ip: string }>;
}

export function parseSubnetLines(lines: string[]): ParsedSubnets {
  const entries: ParsedSubnets['entries'] = [];
  let totalIps = 0;

  for (const line of lines) {
    const parsed = parseSubnetEntry(line);
    if (!parsed) continue;
    entries.push(parsed);
    totalIps += parsed.type === 'ipv4-cidr' ? parsed.range.count : 1;
  }

  return { totalIps, entries };
}

/**
 * Lazily yields IP addresses from parsed subnets without allocating the entire
 * expanded Cloudflare CIDR space (which spans millions of addresses) in memory.
 */
export function* iterateIps(parsed: ParsedSubnets, shuffle = false): Generator<string> {
  if (!shuffle) {
    for (const entry of parsed.entries) {
      if (entry.type === 'single') {
        yield entry.ip;
      } else {
        const { start, count } = entry.range;
        for (let i = 0; i < count; i++) {
          yield uint32ToIpv4((start + i) >>> 0);
        }
      }
    }
    return;
  }

  const entries = [...parsed.entries];
  for (let i = entries.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [entries[i], entries[j]] = [entries[j], entries[i]];
  }

  const states = entries.map((entry) => {
    if (entry.type === 'single') {
      return { type: 'single' as const, ip: entry.ip, done: false };
    }
    const { start, count } = entry.range;
    const offset = Math.floor(Math.random() * count);
    // Any odd integer is coprime to 2^k (IPv4 CIDR block sizes are always powers of 2).
    const step = count <= 1 ? 1 : ((Math.floor(Math.random() * count) | 1) >>> 0) % count || 1;
    return { type: 'cidr' as const, start, count, offset, step, index: 0 };
  });

  let remaining = states.length;
  while (remaining > 0) {
    const pick = Math.floor(Math.random() * remaining);
    const state = states[pick];
    if (state.type === 'single') {
      yield state.ip;
      states[pick] = states[remaining - 1];
      remaining -= 1;
    } else {
      const pos = (state.offset + state.index * state.step) % state.count;
      state.index += 1;
      yield uint32ToIpv4((state.start + pos) >>> 0);
      if (state.index >= state.count) {
        states[pick] = states[remaining - 1];
        remaining -= 1;
      }
    }
  }
}

export function mean(values: number[]): number {
  if (values.length === 0) return 0;
  let sum = 0;
  for (const v of values) sum += v;
  return sum / values.length;
}

export function meanJitter(latencies: number[]): number {
  if (latencies.length <= 1) return 0;
  let sum = 0;
  for (let i = 1; i < latencies.length; i++) {
    sum += Math.abs(latencies[i] - latencies[i - 1]);
  }
  return sum / (latencies.length - 1);
}
