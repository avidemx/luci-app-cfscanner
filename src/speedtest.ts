import https from 'node:https';
import net from 'node:net';
import type { IncomingMessage } from 'node:http';

const SPEED_HOST = 'speed.cloudflare.com';

export function tcpReachabilityCheck(
  ip: string,
  port: number,
  timeoutMs: number,
  signal: AbortSignal
): Promise<{ ok: boolean; reason?: string }> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({ ok: false, reason: 'aborted' });
      return;
    }

    let settled = false;
    const socket = new net.Socket();

    const finish = (ok: boolean, reason?: string) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve({ ok, reason });
    };

    const onAbort = () => finish(false, 'aborted');
    signal.addEventListener('abort', onAbort, { once: true });

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false, `TCP Connect Error port ${port} unreachable (timeout)`));
    socket.once('error', (err) => finish(false, `TCP Connect Error port ${port} unreachable (${err.message})`));
    socket.connect(port, ip);
  });
}

function parseServerTimingSeconds(header: string | string[] | undefined): number {
  if (!header) return 0;
  const value = Array.isArray(header) ? header.join(',') : header;
  const durMatch = /dur=([0-9.]+)/i.exec(value);
  if (durMatch) {
    const ms = Number.parseFloat(durMatch[1]);
    return Number.isFinite(ms) ? ms / 1000 : 0;
  }
  const eqParts = value.split('=');
  if (eqParts.length > 1) {
    const ms = Number.parseFloat(eqParts[1]);
    return Number.isFinite(ms) ? ms / 1000 : 0;
  }
  return 0;
}

function formatHostHeader(ip: string): string {
  return ip.includes(':') ? `[${ip}]` : ip;
}

export interface FrontingResult {
  ok: boolean;
  reason?: string;
}

export function frontingTest(
  ip: string,
  timeoutMs: number,
  signal: AbortSignal
): Promise<FrontingResult> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({ ok: false, reason: 'aborted' });
      return;
    }

    let settled = false;
    const finish = (result: FrontingResult) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      resolve(result);
    };

    const req = https.request(
      {
        host: ip,
        port: 443,
        path: '/',
        method: 'GET',
        servername: SPEED_HOST,
        rejectUnauthorized: false,
        headers: {
          Host: SPEED_HOST,
          Connection: 'close',
        },
        timeout: timeoutMs,
      },
      (res: IncomingMessage) => {
        res.resume();
        res.on('end', () => {
          if (res.statusCode === 200) {
            finish({ ok: true });
          } else {
            finish({ ok: false, reason: `Fronting test error : ${res.statusCode ?? 0}` });
          }
        });
      }
    );

    const onAbort = () => {
      req.destroy(new Error('aborted'));
      finish({ ok: false, reason: 'aborted' });
    };
    signal.addEventListener('abort', onAbort, { once: true });

    req.on('timeout', () => {
      req.destroy();
      finish({ ok: false, reason: 'Fronting test connect timeout' });
    });

    req.on('error', (err) => {
      finish({ ok: false, reason: `Fronting test connection error: ${err.message}` });
    });

    req.end();
  });
}

export interface SpeedTestResult {
  speedMbps: number;
  latencySec: number;
}

export function downloadSpeedTest(
  ip: string,
  nBytes: number,
  headerTimeoutMs: number,
  totalTimeoutMs: number,
  signal: AbortSignal
): Promise<SpeedTestResult> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new Error('aborted'));
      return;
    }

    const startMs = Date.now();
    let settled = false;
    let totalTimer: NodeJS.Timeout | undefined;
    let headerTimer: NodeJS.Timeout | undefined;

    const cleanup = () => {
      if (totalTimer) clearTimeout(totalTimer);
      if (headerTimer) clearTimeout(headerTimer);
      signal.removeEventListener('abort', onAbort);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const req = https.request(
      {
        host: ip,
        port: 443,
        path: `/__down?bytes=${encodeURIComponent(String(Math.max(1, nBytes)))}`,
        method: 'GET',
        servername: SPEED_HOST,
        rejectUnauthorized: true,
        headers: {
          Host: SPEED_HOST,
          Connection: 'close',
        },
      },
      (res: IncomingMessage) => {
        if (headerTimer) clearTimeout(headerTimer);

        if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 300) {
          res.resume();
          req.destroy();
          fail(new Error(`unexpected download status ${res.statusCode ?? 0} from ${formatHostHeader(ip)}`));
          return;
        }

        let received = 0;
        res.on('data', (chunk: Buffer) => {
          received += chunk.length;
        });

        res.on('end', () => {
          if (settled) return;
          if (received === 0) {
            fail(new Error('empty download response body'));
            return;
          }
          settled = true;
          cleanup();
          const totalSec = (Date.now() - startMs) / 1000;
          const cfSec = parseServerTimingSeconds(res.headers['server-timing']);
          const downloadSec = Math.max(0.001, totalSec - cfSec);
          const speedMbps = (received * 8) / (downloadSec * 1_000_000);
          resolve({ speedMbps, latencySec: downloadSec });
        });

        res.on('error', (err) => {
          fail(new Error(`error reading download body: ${err.message}`));
        });
      }
    );

    const onAbort = () => {
      req.destroy();
      fail(new Error('aborted'));
    };
    signal.addEventListener('abort', onAbort, { once: true });

    headerTimer = setTimeout(() => {
      req.destroy();
      fail(new Error(`error awaiting download response (header timeout ${headerTimeoutMs}ms)`));
    }, headerTimeoutMs);

    totalTimer = setTimeout(() => {
      req.destroy();
      fail(new Error(`error reading download body (total timeout ${totalTimeoutMs}ms)`));
    }, totalTimeoutMs);

    req.on('error', (err) => {
      fail(new Error(`error awaiting download response: ${err.message}`));
    });

    req.end();
  });
}

export function uploadSpeedTest(
  ip: string,
  nBytes: number,
  headerTimeoutMs: number,
  totalTimeoutMs: number,
  signal: AbortSignal
): Promise<SpeedTestResult> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new Error('aborted'));
      return;
    }

    const payloadSize = Math.max(1, nBytes);
    const payload = Buffer.alloc(payloadSize, '0');
    const startMs = Date.now();
    let settled = false;
    let totalTimer: NodeJS.Timeout | undefined;
    let headerTimer: NodeJS.Timeout | undefined;

    const cleanup = () => {
      if (totalTimer) clearTimeout(totalTimer);
      if (headerTimer) clearTimeout(headerTimer);
      signal.removeEventListener('abort', onAbort);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const req = https.request(
      {
        host: ip,
        port: 443,
        path: '/__up',
        method: 'POST',
        servername: SPEED_HOST,
        rejectUnauthorized: true,
        headers: {
          Host: SPEED_HOST,
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(payload.length),
          Connection: 'close',
        },
      },
      (res: IncomingMessage) => {
        if (headerTimer) clearTimeout(headerTimer);
        res.resume();

        res.on('end', () => {
          if (settled) return;
          if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 300) {
            fail(new Error(`unexpected upload status ${res.statusCode ?? 0} from ${formatHostHeader(ip)}`));
            return;
          }
          settled = true;
          cleanup();
          const totalSec = (Date.now() - startMs) / 1000;
          const cfSec = parseServerTimingSeconds(res.headers['server-timing']);
          const latencySec = Math.max(0.001, totalSec - cfSec);
          const mb = (payload.length * 8) / 1_000_000;
          const speedMbps = mb / latencySec;
          resolve({ speedMbps, latencySec });
        });

        res.on('error', (err) => {
          fail(new Error(`error reading upload response: ${err.message}`));
        });
      }
    );

    const onAbort = () => {
      req.destroy();
      fail(new Error('aborted'));
    };
    signal.addEventListener('abort', onAbort, { once: true });

    headerTimer = setTimeout(() => {
      req.destroy();
      fail(new Error(`error awaiting upload response (header timeout ${headerTimeoutMs}ms)`));
    }, headerTimeoutMs);

    totalTimer = setTimeout(() => {
      req.destroy();
      fail(new Error(`error completing upload (total timeout ${totalTimeoutMs}ms)`));
    }, totalTimeoutMs);

    req.on('error', (err) => {
      fail(new Error(`error awaiting upload response: ${err.message}`));
    });

    req.write(payload);
    req.end();
  });
}
