import fs from 'node:fs';
import path from 'node:path';
import { iterateIps, mean, meanJitter, parseSubnetEntry, parseSubnetLines } from './ipUtils.js';
import { downloadSpeedTest, frontingTest, tcpReachabilityCheck, uploadSpeedTest } from './speedtest.js';
import type {
  ActionResponse,
  CidrOption,
  LogsResponse,
  ResultsResponse,
  ScannerProtocol,
  ScannerSettings,
  ScanResultRow,
  StatusResponse,
  SubnetCatalogResponse,
  SubnetSourceMode,
} from './types.js';

const DEFAULT_SUBNET_PATH = '/usr/share/cfscanner/cf.local.iplist';
const CLOUDFLARE_SUBNET_FILE = path.resolve(process.cwd(), 'data', 'cf.local.iplist');
const CLOUDFRONT_SUBNET_FILE = path.resolve(process.cwd(), 'data', 'cloudfront.local.iplist');
const HTTP_SETUP_GRACE_MS = 5000;
const MAX_LOG_LINES = 500;
const RETURN_LOG_LINES = 150;
const MAX_RESULTS_DISPLAY = 100;

const UUID_REGEX = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
const DNS_HOST_REGEX = /^[A-Za-z0-9.-]+$/;

function isUint(value: string): boolean {
  return /^\d+$/.test(value);
}

function isDecimal(value: string): boolean {
  return /^\d+(\.\d+)?$/.test(value);
}

function formatTimestamp(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}/${pad(date.getMonth() + 1)}/${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function formatResultFilename(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}_${pad(date.getHours())}-${pad(date.getMinutes())}-${pad(date.getSeconds())}_final.txt`;
}

function loadCidrOptions(filePath: string): CidrOption[] {
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const seen = new Set<string>();
    const options: CidrOption[] = [];
    for (const raw of content.split(/\r?\n/)) {
      const cidr = raw.trim();
      if (!cidr || cidr.startsWith('#') || seen.has(cidr)) continue;
      const parsed = parseSubnetEntry(cidr);
      if (!parsed) continue;
      seen.add(cidr);
      options.push({
        cidr,
        ipCount: parsed.type === 'ipv4-cidr' ? parsed.range.count : 1,
      });
    }
    return options;
  } catch {
    return [];
  }
}

export class CFScannerService {
  private readonly cloudflareCatalog: CidrOption[];
  private readonly cloudfrontCatalog: CidrOption[];
  private readonly cloudflareSet: Set<string>;
  private readonly cloudfrontSet: Set<string>;
  private settings: ScannerSettings;

  private running = false;
  private successful = 0;
  private total = 0;
  private logs: string[] = [];
  private results: ScanResultRow[] = [];
  private resultFile = '';
  private abortController: AbortController | null = null;
  private scanPromise: Promise<void> | null = null;

  constructor() {
    this.cloudflareCatalog = loadCidrOptions(CLOUDFLARE_SUBNET_FILE);
    this.cloudfrontCatalog = loadCidrOptions(CLOUDFRONT_SUBNET_FILE);
    this.cloudflareSet = new Set(this.cloudflareCatalog.map((item) => item.cidr));
    this.cloudfrontSet = new Set(this.cloudfrontCatalog.map((item) => item.cidr));

    const initialCf = this.cloudflareCatalog.map((item) => item.cidr);
    const initialFront = this.cloudfrontCatalog.map((item) => item.cidr);

    this.settings = {
      enabled: '1',
      protocol: 'vmess',
      uuid: '',
      host: '',
      port: '443',
      path: '/api01',
      threads: '4',
      subnets: initialCf.join('\n'),
      subnet_source_mode: 'cloudflare',
      selected_cloudflare_cidrs: initialCf,
      selected_cloudfront_cidrs: initialFront,
      manual_subnets: '',
      tries: '1',
      shuffle: '1',
      download_speed: '50',
      download_time: '2',
      download_latency: '3',
      upload: '0',
      upload_speed: '50',
      upload_time: '2',
      upload_latency: '3',
      fronting: '0',
      fronting_timeout: '1',
    };
  }

  public getSettings(): ScannerSettings {
    return {
      ...this.settings,
      selected_cloudflare_cidrs: [...this.settings.selected_cloudflare_cidrs],
      selected_cloudfront_cidrs: [...this.settings.selected_cloudfront_cidrs],
    };
  }

  public getSubnetCatalog(): SubnetCatalogResponse {
    return {
      cloudflare: this.cloudflareCatalog,
      cloudfront: this.cloudfrontCatalog,
    };
  }

  public getBundledSubnets(source?: string): string {
    const file = source === 'cloudfront' ? CLOUDFRONT_SUBNET_FILE : CLOUDFLARE_SUBNET_FILE;
    try {
      return fs.readFileSync(file, 'utf-8');
    } catch {
      return '';
    }
  }

  private normalizeSourceMode(value: unknown): SubnetSourceMode {
    if (value === 'cloudfront' || value === 'manual' || value === 'cloudflare') {
      return value;
    }
    return this.settings.subnet_source_mode;
  }

  private filterValidCidrs(list: unknown, allowed: Set<string>, fallback: string[]): string[] {
    if (!Array.isArray(list)) return [...fallback];
    const unique = new Set<string>();
    for (const item of list) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim();
      if (trimmed && allowed.has(trimmed)) {
        unique.add(trimmed);
      }
    }
    return Array.from(unique);
  }

  private getEffectiveSubnetLines(cfg: ScannerSettings): string[] {
    if (cfg.subnet_source_mode === 'cloudflare') {
      return cfg.selected_cloudflare_cidrs;
    }
    if (cfg.subnet_source_mode === 'cloudfront') {
      return cfg.selected_cloudfront_cidrs;
    }
    return cfg.manual_subnets
      .split(/[\r\n,]+/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#'));
  }

  public updateSettings(input: Partial<ScannerSettings>): { ok: boolean; message: string; settings: ScannerSettings } {
    const mode = this.normalizeSourceMode(input.subnet_source_mode);
    const selectedCf = this.filterValidCidrs(
      input.selected_cloudflare_cidrs,
      this.cloudflareSet,
      this.settings.selected_cloudflare_cidrs
    );
    const selectedFront = this.filterValidCidrs(
      input.selected_cloudfront_cidrs,
      this.cloudfrontSet,
      this.settings.selected_cloudfront_cidrs
    );
    const manualSubnets =
      typeof input.manual_subnets === 'string'
        ? input.manual_subnets.trim()
        : this.settings.manual_subnets;

    const next: ScannerSettings = {
      enabled: input.enabled === '0' ? '0' : input.enabled === '1' ? '1' : this.settings.enabled,
      protocol: this.normalizeProtocol(input.protocol ?? this.settings.protocol),
      uuid: typeof input.uuid === 'string' ? input.uuid.trim() : this.settings.uuid,
      host: typeof input.host === 'string' ? input.host.trim() : this.settings.host,
      port: typeof input.port === 'string' ? input.port.trim() : String(input.port ?? this.settings.port),
      path: typeof input.path === 'string' ? input.path.trim() : this.settings.path,
      subnets: typeof input.subnets === 'string' ? input.subnets.trim() : this.settings.subnets,
      subnet_source_mode: mode,
      selected_cloudflare_cidrs: selectedCf,
      selected_cloudfront_cidrs: selectedFront,
      manual_subnets: manualSubnets,
      threads: typeof input.threads === 'string' ? input.threads.trim() : String(input.threads ?? this.settings.threads),
      tries: typeof input.tries === 'string' ? input.tries.trim() : String(input.tries ?? this.settings.tries),
      shuffle: input.shuffle === '0' ? '0' : input.shuffle === '1' ? '1' : this.settings.shuffle,
      fronting: input.fronting === '1' ? '1' : input.fronting === '0' ? '0' : this.settings.fronting,
      fronting_timeout:
        typeof input.fronting_timeout === 'string'
          ? input.fronting_timeout.trim()
          : String(input.fronting_timeout ?? this.settings.fronting_timeout),
      download_speed:
        typeof input.download_speed === 'string'
          ? input.download_speed.trim()
          : String(input.download_speed ?? this.settings.download_speed),
      download_time:
        typeof input.download_time === 'string'
          ? input.download_time.trim()
          : String(input.download_time ?? this.settings.download_time),
      download_latency:
        typeof input.download_latency === 'string'
          ? input.download_latency.trim()
          : String(input.download_latency ?? this.settings.download_latency),
      upload: input.upload === '1' ? '1' : input.upload === '0' ? '0' : this.settings.upload,
      upload_speed:
        typeof input.upload_speed === 'string'
          ? input.upload_speed.trim()
          : String(input.upload_speed ?? this.settings.upload_speed),
      upload_time:
        typeof input.upload_time === 'string'
          ? input.upload_time.trim()
          : String(input.upload_time ?? this.settings.upload_time),
      upload_latency:
        typeof input.upload_latency === 'string'
          ? input.upload_latency.trim()
          : String(input.upload_latency ?? this.settings.upload_latency),
    };

    if (next.path && !next.path.startsWith('/')) {
      next.path = '/' + next.path;
    }

    // Sync effective subnets field from the active source selection
    next.subnets = this.getEffectiveSubnetLines(next).join('\n');

    const numericError = this.validateCommonFields(next);
    if (numericError) {
      return { ok: false, message: numericError, settings: this.getSettings() };
    }

    this.settings = next;
    return { ok: true, message: 'Settings saved', settings: this.getSettings() };
  }

  private normalizeProtocol(value: string): ScannerProtocol {
    const lower = value.toLowerCase();
    if (lower === 'trojan' || lower === 'vless' || lower === 'vmess') return lower;
    return 'vmess';
  }

  private validateCommonFields(cfg: ScannerSettings): string | null {
    if (!isUint(cfg.port) || Number(cfg.port) < 1 || Number(cfg.port) > 65535) {
      return 'Port must be between 1 and 65535';
    }
    if (!isUint(cfg.threads) || Number(cfg.threads) < 1 || Number(cfg.threads) > 64) {
      return 'Threads must be between 1 and 64';
    }
    if (!isUint(cfg.tries) || Number(cfg.tries) < 1 || Number(cfg.tries) > 10) {
      return 'Tries must be between 1 and 10';
    }
    const decimals: Array<[string, string]> = [
      ['download_speed', cfg.download_speed],
      ['download_time', cfg.download_time],
      ['download_latency', cfg.download_latency],
      ['upload_speed', cfg.upload_speed],
      ['upload_time', cfg.upload_time],
      ['upload_latency', cfg.upload_latency],
      ['fronting_timeout', cfg.fronting_timeout],
    ];
    for (const [key, val] of decimals) {
      if (!isDecimal(val) || Number(val) <= 0) {
        return `Invalid numeric scan option (${key}): ${val}`;
      }
    }

    const effectiveLines = this.getEffectiveSubnetLines(cfg);
    if (effectiveLines.length === 0) {
      if (cfg.subnet_source_mode === 'manual') {
        return 'Enter at least 1 IP address or CIDR in Manual Input';
      }
      return 'Select at least 1 CIDR from the Subnet Source list';
    }

    if (cfg.subnet_source_mode === 'manual') {
      const invalid = effectiveLines.filter((line) => parseSubnetEntry(line) === null);
      if (invalid.length > 0) {
        return `Invalid manual IP/CIDR format: ${invalid.slice(0, 3).join(', ')}`;
      }
    }
    return null;
  }

  private validateStartConfig(cfg: ScannerSettings): string | null {
    if (cfg.protocol === 'vmess' || cfg.protocol === 'vless') {
      if (!UUID_REGEX.test(cfg.uuid)) {
        return 'VMess/VLESS requires a valid UUID';
      }
    } else if (cfg.protocol === 'trojan') {
      if (!cfg.uuid) {
        return 'Trojan password is required';
      }
    } else {
      return `Unsupported protocol: ${cfg.protocol}`;
    }

    if (!cfg.host || !DNS_HOST_REGEX.test(cfg.host) || !cfg.host.includes('.')) {
      return 'WebSocket Host must be a DNS name';
    }

    if (!cfg.path) {
      return 'WebSocket Path is required';
    }

    return this.validateCommonFields(cfg);
  }

  private resolveSubnetLines(cfg: ScannerSettings): { lines: string[]; error?: string } {
    const effective = this.getEffectiveSubnetLines(cfg);
    if (effective.length > 0) {
      return { lines: effective };
    }

    const trimmed = cfg.subnets.trim();
    if (
      trimmed === DEFAULT_SUBNET_PATH ||
      trimmed === 'data/cf.local.iplist' ||
      trimmed === 'cf.local.iplist'
    ) {
      return { lines: this.cloudflareCatalog.map((item) => item.cidr) };
    }

    return {
      lines: [],
      error:
        cfg.subnet_source_mode === 'manual'
          ? 'Enter at least 1 IP address or CIDR in Manual Input'
          : 'Select at least 1 CIDR from the Subnet Source list',
    };
  }

  private appendLog(line: string): void {
    this.logs.push(line);
    if (this.logs.length > MAX_LOG_LINES) {
      this.logs.splice(0, this.logs.length - MAX_LOG_LINES);
    }
  }

  public getStatus(): StatusResponse {
    return {
      running: this.running,
      successful: this.successful,
      total: this.total,
      message: this.running ? 'Scan running' : 'Scanner stopped',
    };
  }

  public getLogs(): LogsResponse {
    const tail = this.logs.slice(-RETURN_LOG_LINES);
    return { content: tail.join('\n') };
  }

  public getResults(): ResultsResponse {
    const sorted = [...this.results].sort((a, b) => a.latencyMs - b.latencyMs).slice(0, MAX_RESULTS_DISPLAY);
    const content = sorted.map((r) => `${r.latencyMs} ${r.ip}`).join('\n');
    return {
      content,
      file: this.resultFile,
    };
  }

  public clearLogs(): ActionResponse {
    this.logs = [];
    return { ok: true, message: 'Recent logs cleared' };
  }

  public start(): ActionResponse {
    if (this.running) {
      return { ok: true, message: 'Scan is already running' };
    }

    const cfg = this.getSettings();
    const validationError = this.validateStartConfig(cfg);
    if (validationError) {
      return { ok: false, message: validationError };
    }

    const subnetData = this.resolveSubnetLines(cfg);
    if (subnetData.error) {
      return { ok: false, message: subnetData.error };
    }

    const parsed = parseSubnetLines(subnetData.lines);
    if (parsed.totalIps <= 0) {
      return { ok: false, message: 'Scanning Failed : No IP detected' };
    }

    const controller = new AbortController();
    this.abortController = controller;
    this.running = true;
    this.successful = 0;
    this.total = parsed.totalIps;
    this.results = [];
    this.logs = [];
    this.resultFile = formatResultFilename();

    const dlLatencySec = Number(cfg.download_latency);
    const dlTimeSec = Number(cfg.download_time);
    const ulLatencySec = Number(cfg.upload_latency);
    const ulTimeSec = Number(cfg.upload_time);

    this.appendLog('-------------------------------------');
    this.appendLog('Configuration :');
    this.appendLog(`Protocol : ${cfg.protocol}`);
    this.appendLog(`UUID / Password : ${cfg.uuid ? 'configured' : 'not configured'}`);
    this.appendLog(`WS Header Host: ${cfg.host}`);
    this.appendLog(`WS Header Path : ${cfg.path}`);
    this.appendLog(`Address Port : ${cfg.port}`);
    this.appendLog(`Subnet Source : ${cfg.subnet_source_mode} (${subnetData.lines.length} entries)`);
    this.appendLog(`Upload Test : ${cfg.upload === '1'}`);
    this.appendLog(`Fronting Request Test : ${cfg.fronting === '1'}`);
    this.appendLog(`Minimum Download Speed : ${cfg.download_speed}`);
    this.appendLog(`Maximum Download Time : ${cfg.download_time}`);
    this.appendLog(`Minimum Upload Speed : ${cfg.upload_speed}`);
    this.appendLog(`Maximum Upload Time : ${cfg.upload_time}`);
    this.appendLog(`Fronting Timeout : ${cfg.fronting_timeout}`);
    this.appendLog(`Maximum Download Latency : ${cfg.download_latency}`);
    this.appendLog(`Maximum Upload Latency : ${cfg.upload_latency}`);
    this.appendLog(`HTTP Setup Grace : ${HTTP_SETUP_GRACE_MS / 1000}s`);
    this.appendLog(`Effective Download Header Timeout : ${dlLatencySec + HTTP_SETUP_GRACE_MS / 1000}s`);
    this.appendLog(`Effective Download Total Timeout : ${dlTimeSec + dlLatencySec + HTTP_SETUP_GRACE_MS / 1000}s`);
    this.appendLog(`Effective Upload Header Timeout : ${ulLatencySec + HTTP_SETUP_GRACE_MS / 1000}s`);
    this.appendLog(`Effective Upload Total Timeout : ${ulTimeSec + ulLatencySec + HTTP_SETUP_GRACE_MS / 1000}s`);
    this.appendLog(`Number of Tries : ${cfg.tries}`);
    this.appendLog(`Shuffling : ${cfg.shuffle === '1'}`);
    this.appendLog(`Total Threads : ${cfg.threads}`);
    this.appendLog('-------------------------------------');
    this.appendLog(
      `${formatTimestamp()} INFO Notice: embedded xray-core is unavailable in the Node.js web runtime; running direct HTTPS edge probes to speed.cloudflare.com.`
    );
    this.appendLog(`Starting to scan ${parsed.totalIps} IPs.`);
    this.appendLog('');

    this.scanPromise = this.runScanLoop(cfg, parsed, controller.signal);
    return { ok: true, message: 'Scan start requested' };
  }

  public async stop(): Promise<ActionResponse> {
    if (!this.running && !this.abortController) {
      return { ok: true, message: 'Scanner stopped' };
    }

    this.abortController?.abort();
    if (this.scanPromise) {
      try {
        await this.scanPromise;
      } catch {
        // Scan cancellation is expected.
      }
    }
    this.running = false;
    this.abortController = null;
    this.scanPromise = null;
    return { ok: true, message: 'Scanner stopped' };
  }

  private async runScanLoop(
    cfg: ScannerSettings,
    parsed: ReturnType<typeof parseSubnetLines>,
    signal: AbortSignal
  ): Promise<void> {
    const startMs = Date.now();
    const threads = Math.max(1, Math.min(64, Number(cfg.threads)));
    const tries = Math.max(1, Math.min(10, Number(cfg.tries)));
    const doFronting = cfg.fronting === '1';
    const frontingTimeoutMs = Math.max(100, Number(cfg.fronting_timeout) * 1000);
    const minDlSpeedKbps = Number(cfg.download_speed);
    const maxDlTimeSec = Number(cfg.download_time);
    const maxDlLatencySec = Number(cfg.download_latency);
    const doUpload = cfg.upload === '1';
    const minUlSpeedKbps = Number(cfg.upload_speed);
    const maxUlTimeSec = Number(cfg.upload_time);
    const maxUlLatencySec = Number(cfg.upload_latency);

    const ipGen = iterateIps(parsed, cfg.shuffle === '1');
    const portNum = Math.max(1, Math.min(65535, Number(cfg.port) || 443));

    const worker = async () => {
      while (!signal.aborted) {
        const next = ipGen.next();
        if (next.done) break;
        const ip = next.value;

        await this.scanSingleIp(ip, {
          port: portNum,
          tries,
          doFronting,
          frontingTimeoutMs,
          minDlSpeedKbps,
          maxDlTimeSec,
          maxDlLatencySec,
          doUpload,
          minUlSpeedKbps,
          maxUlTimeSec,
          maxUlLatencySec,
          signal,
        });
      }
    };

    try {
      await Promise.all(Array.from({ length: threads }, () => worker()));
      const elapsedSec = ((Date.now() - startMs) / 1000).toFixed(2);
      this.appendLog('');
      if (signal.aborted) {
        this.appendLog(`${formatTimestamp()} INFO Scan stopped by user after ${elapsedSec}s`);
      } else {
        this.appendLog(`Sorted IPS Written in : ${this.resultFile}`);
        this.appendLog(`Time Elapse : ${elapsedSec}s`);
      }
    } catch (err) {
      this.appendLog(`${formatTimestamp()} ERROR Scanner loop failed: ${(err as Error).message}`);
    } finally {
      this.running = false;
      this.abortController = null;
      this.scanPromise = null;
    }
  }

  private async scanSingleIp(
    ip: string,
    opts: {
      port: number;
      tries: number;
      doFronting: boolean;
      frontingTimeoutMs: number;
      minDlSpeedKbps: number;
      maxDlTimeSec: number;
      maxDlLatencySec: number;
      doUpload: boolean;
      minUlSpeedKbps: number;
      maxUlTimeSec: number;
      maxUlLatencySec: number;
      signal: AbortSignal;
    }
  ): Promise<void> {
    const tcpTimeoutMs = Math.min(1500, Math.max(300, opts.frontingTimeoutMs));
    const tcp = await tcpReachabilityCheck(ip, opts.port, tcpTimeoutMs, opts.signal);
    if (opts.signal.aborted) return;
    if (!tcp.ok) {
      this.appendLog(`${formatTimestamp()} FAIL ${ip.padEnd(15)} ${tcp.reason ?? 'TCP Connect Error'}`);
      return;
    }

    const dlSpeeds: number[] = [];
    const dlLatenciesMs: number[] = [];
    const ulSpeeds: number[] = [];
    const ulLatenciesMs: number[] = [];

    for (let i = 0; i < opts.tries; i++) {
      if (opts.signal.aborted) return;

      if (opts.doFronting) {
        const front = await frontingTest(ip, opts.frontingTimeoutMs, opts.signal);
        if (opts.signal.aborted) return;
        if (!front.ok) {
          this.appendLog(`${formatTimestamp()} FAIL ${ip.padEnd(15)} ${front.reason ?? 'Fronting test failed'}`);
          return;
        }
      }

      const dlBytes = Math.max(1000, Math.floor(opts.minDlSpeedKbps * 1000 * opts.maxDlTimeSec));
      const dlHeaderTimeoutMs = Math.floor(opts.maxDlLatencySec * 1000) + HTTP_SETUP_GRACE_MS;
      const dlTotalTimeoutMs = Math.floor((opts.maxDlTimeSec + opts.maxDlLatencySec) * 1000) + HTTP_SETUP_GRACE_MS;

      let dlSpeedMbps = 0;
      let dlLatencySec = 0;
      try {
        const dl = await downloadSpeedTest(ip, dlBytes, dlHeaderTimeoutMs, dlTotalTimeoutMs, opts.signal);
        dlSpeedMbps = dl.speedMbps;
        dlLatencySec = dl.latencySec;
      } catch (err) {
        if (opts.signal.aborted) return;
        this.appendLog(`${formatTimestamp()} FAIL ${ip} Download Error ${(err as Error).message}`);
        return;
      }

      if (dlLatencySec >= opts.maxDlLatencySec) {
        this.appendLog(
          `${formatTimestamp()} FAIL ${ip} High Download latency ${dlLatencySec.toFixed(4)} s > ${opts.maxDlLatencySec.toFixed(4)} s`
        );
        return;
      }

      const dlSpeedKbps = (dlSpeedMbps / 8) * 1000;
      if (dlSpeedKbps <= opts.minDlSpeedKbps) {
        this.appendLog(
          `${formatTimestamp()} FAIL ${ip} Download too slow ${dlSpeedKbps.toFixed(4)} kBps < ${opts.minDlSpeedKbps.toFixed(4)} kBps`
        );
        return;
      }

      dlSpeeds.push(dlSpeedMbps);
      dlLatenciesMs.push(Math.round(dlLatencySec * 1000));

      let ulSpeedMbps = 0;
      let ulLatencySec = 0;
      if (opts.doUpload) {
        const ulBytes = Math.max(1000, Math.floor(opts.minUlSpeedKbps * 1000 * opts.maxUlTimeSec));
        const ulHeaderTimeoutMs = Math.floor(opts.maxUlLatencySec * 1000) + HTTP_SETUP_GRACE_MS;
        const ulTotalTimeoutMs = Math.floor((opts.maxUlTimeSec + opts.maxUlLatencySec) * 1000) + HTTP_SETUP_GRACE_MS;

        try {
          const ul = await uploadSpeedTest(ip, ulBytes, ulHeaderTimeoutMs, ulTotalTimeoutMs, opts.signal);
          ulSpeedMbps = ul.speedMbps;
          ulLatencySec = ul.latencySec;
        } catch (err) {
          if (opts.signal.aborted) return;
          this.appendLog(`${formatTimestamp()} FAIL ${ip} Upload Error ${(err as Error).message}`);
          return;
        }

        if (ulLatencySec >= opts.maxUlLatencySec) {
          this.appendLog(`${formatTimestamp()} FAIL ${ip} High Upload Latency`);
          return;
        }

        const ulSpeedKbps = (ulSpeedMbps / 8) * 1000;
        if (ulSpeedKbps <= opts.minUlSpeedKbps) {
          this.appendLog(
            `${formatTimestamp()} FAIL ${ip} Upload too slow ${ulSpeedKbps.toFixed(4)} kBps < ${opts.minUlSpeedKbps.toFixed(4)} kBps`
          );
          return;
        }

        ulSpeeds.push(ulSpeedMbps);
        ulLatenciesMs.push(Math.round(ulLatencySec * 1000));
      }

      this.appendLog(
        `${formatTimestamp()} INFO ${ip} Download: ${dlSpeedMbps.toFixed(4)}mbps , Upload: ${ulSpeedMbps.toFixed(4)}mbps , UP_Latency: ${Math.round(ulLatencySec * 1000)}ms , DL_Latency: ${Math.round(dlLatencySec * 1000)}ms`
      );
    }

    const avgDlSpeed = mean(dlSpeeds);
    const avgDlLatency = mean(dlLatenciesMs);
    const avgDlJitter = meanJitter(dlLatenciesMs);
    const avgUlSpeed = opts.doUpload ? mean(ulSpeeds) : -1;
    const avgUlLatency = opts.doUpload ? mean(ulLatenciesMs) : -1;
    const avgUlJitter = opts.doUpload ? meanJitter(ulLatenciesMs) : -1;

    this.results.push({
      ip,
      latencyMs: Math.round(avgDlLatency),
      meanDownloadSpeed: avgDlSpeed,
      meanUploadSpeed: avgUlSpeed,
      meanDownloadLatency: avgDlLatency,
      meanUploadLatency: avgUlLatency,
      downloadMeanJitter: avgDlJitter,
      uploadMeanJitter: avgUlJitter,
    });
    this.successful += 1;

    this.appendLog(
      `${formatTimestamp()} [OK] ${ip.padEnd(15)} avg_down_speed: ${avgDlSpeed.toFixed(2).padStart(7)}mbps avg_up_speed: ${avgUlSpeed.toFixed(4).padStart(7)}mbps avg_down_latency: ${avgDlLatency.toFixed(2).padStart(6)}ms avg_up_latency: ${avgUlLatency.toFixed(2).padStart(6)}ms avg_down_jitter: ${avgDlJitter.toFixed(2).padStart(6)}ms avg_up_jitter: ${avgUlJitter.toFixed(2).padStart(4)}ms`
    );
  }
}
