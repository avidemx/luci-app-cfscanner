import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const XRAY_RELEASES_API = 'https://api.github.com/repos/XTLS/Xray-core/releases/latest';
const XRAY_DOWNLOAD_BASE = 'https://github.com/XTLS/Xray-core/releases/download';
const LOCAL_XRAY_DIR = path.resolve(process.cwd(), 'data', 'bin');
const LOCAL_XRAY_BIN = path.join(LOCAL_XRAY_DIR, 'xray');
const TAG_REGEX = /^v\d+\.\d+\.\d+(?:[.-][A-Za-z0-9]+)*$/;
const VERSION_REGEX = /Xray\s+v?(\d+\.\d+\.\d+(?:[.-][A-Za-z0-9]+)*)/i;

export interface XrayStatusResponse {
  installed: boolean;
  installed_version: string;
  latest_version: string;
  update_available: boolean;
  arch_asset: string;
  binary_path: string;
  message: string;
}

export interface XrayUpdateResponse {
  ok: boolean;
  installed_version: string;
  latest_version: string;
  binary_path: string;
  message: string;
}

function normalizeVersion(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  return trimmed.startsWith('v') ? trimmed : `v${trimmed}`;
}

function compareVersions(a: string, b: string): number {
  const parse = (v: string) =>
    v
      .replace(/^v/i, '')
      .split('-')[0]
      .split('.')
      .map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const na = pa[i] ?? 0;
    const nb = pb[i] ?? 0;
    if (na > nb) return 1;
    if (na < nb) return -1;
  }
  return 0;
}

function detectArchAsset(): string {
  const arch = os.arch();
  switch (arch) {
    case 'x64':
      return 'Xray-linux-64.zip';
    case 'ia32':
      return 'Xray-linux-32.zip';
    case 'arm64':
      return 'Xray-linux-arm64-v8a.zip';
    case 'arm':
      return 'Xray-linux-arm32-v7a.zip';
    case 'riscv64':
      return 'Xray-linux-riscv64.zip';
    case 'mipsel':
      return 'Xray-linux-mips32le.zip';
    case 'mips':
      return 'Xray-linux-mips32.zip';
    default:
      return '';
  }
}

async function findXrayBinary(): Promise<string> {
  const candidates = [LOCAL_XRAY_BIN, '/usr/bin/xray', '/usr/local/bin/xray'];
  for (const candidate of candidates) {
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile() && (stat.mode & 0o111) !== 0) {
        return candidate;
      }
    } catch {
      // Ignore missing candidates.
    }
  }
  try {
    const { stdout } = await execFileAsync('which', ['xray'], { timeout: 3000 });
    const found = stdout.trim();
    if (found) return found;
  } catch {
    // xray not in PATH.
  }
  return '';
}

async function readInstalledVersion(binPath: string): Promise<string> {
  if (!binPath) return '';
  try {
    const { stdout, stderr } = await execFileAsync(binPath, ['version'], { timeout: 5000 });
    const combined = `${stdout}\n${stderr}`;
    const match = VERSION_REGEX.exec(combined);
    if (match) return normalizeVersion(match[1]);
    return '';
  } catch {
    return '';
  }
}

async function fetchLatestReleaseTag(): Promise<string> {
  const response = await fetch(XRAY_RELEASES_API, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'luci-app-cfscanner-updater',
    },
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) {
    throw new Error(`GitHub API returned HTTP ${response.status}`);
  }
  const data = (await response.json()) as { tag_name?: string };
  const tag = typeof data.tag_name === 'string' ? data.tag_name.trim() : '';
  if (!TAG_REGEX.test(tag)) {
    throw new Error('Unexpected release tag received from GitHub');
  }
  return tag;
}

export async function getXrayStatus(checkLatest: boolean): Promise<XrayStatusResponse> {
  const archAsset = detectArchAsset();
  const binPath = await findXrayBinary();
  const installedVersion = await readInstalledVersion(binPath);
  const installed = Boolean(binPath && installedVersion);

  let latestVersion = '';
  let updateAvailable = false;
  let message = installed ? `Installed at ${binPath}` : 'External Xray binary is not installed';

  if (checkLatest) {
    try {
      latestVersion = await fetchLatestReleaseTag();
      if (!installed) {
        updateAvailable = true;
        message = `Official release ${latestVersion} is ready to install`;
      } else if (compareVersions(latestVersion, installedVersion) > 0) {
        updateAvailable = true;
        message = `Update available: ${installedVersion} -> ${latestVersion}`;
      } else {
        updateAvailable = false;
        message = `Xray-core is up to date (${installedVersion})`;
      }
    } catch (err) {
      message = `Failed to check official releases: ${(err as Error).message}`;
    }
  }

  return {
    installed,
    installed_version: installedVersion,
    latest_version: latestVersion,
    update_available: updateAvailable,
    arch_asset: archAsset,
    binary_path: binPath,
    message,
  };
}

export async function updateXrayFromOfficial(): Promise<XrayUpdateResponse> {
  const archAsset = detectArchAsset();
  if (!archAsset) {
    return {
      ok: false,
      installed_version: '',
      latest_version: '',
      binary_path: '',
      message: `Unsupported CPU architecture: ${os.arch()}`,
    };
  }

  let latestTag = '';
  try {
    latestTag = await fetchLatestReleaseTag();
  } catch (err) {
    return {
      ok: false,
      installed_version: '',
      latest_version: '',
      binary_path: '',
      message: `Failed to fetch latest official release: ${(err as Error).message}`,
    };
  }

  const downloadUrl = `${XRAY_DOWNLOAD_BASE}/${encodeURIComponent(latestTag)}/${encodeURIComponent(archAsset)}`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xray-update-'));
  const zipPath = path.join(tempDir, archAsset);
  const extractedBin = path.join(tempDir, 'xray');

  try {
    const res = await fetch(downloadUrl, {
      redirect: 'follow',
      headers: { 'User-Agent': 'luci-app-cfscanner-updater' },
      signal: AbortSignal.timeout(60000),
    });
    if (!res.ok) {
      throw new Error(`Download failed with HTTP ${res.status}`);
    }
    const arrayBuffer = await res.arrayBuffer();
    if (arrayBuffer.byteLength < 1024) {
      throw new Error('Downloaded archive is unexpectedly small');
    }
    fs.writeFileSync(zipPath, Buffer.from(arrayBuffer));

    await execFileAsync('unzip', ['-o', zipPath, 'xray', '-d', tempDir], { timeout: 30000 });
    if (!fs.existsSync(extractedBin)) {
      throw new Error('Official archive did not contain the xray binary');
    }

    fs.mkdirSync(LOCAL_XRAY_DIR, { recursive: true });
    fs.chmodSync(extractedBin, 0o755);
    const stagingPath = `${LOCAL_XRAY_BIN}.tmp`;
    fs.copyFileSync(extractedBin, stagingPath);
    fs.chmodSync(stagingPath, 0o755);
    fs.renameSync(stagingPath, LOCAL_XRAY_BIN);

    const installedVersion = await readInstalledVersion(LOCAL_XRAY_BIN);
    if (!installedVersion) {
      throw new Error('Installed xray binary failed version verification');
    }

    return {
      ok: true,
      installed_version: installedVersion,
      latest_version: latestTag,
      binary_path: LOCAL_XRAY_BIN,
      message: `Xray-core updated to ${installedVersion}`,
    };
  } catch (err) {
    const currentBin = await findXrayBinary();
    const currentVer = await readInstalledVersion(currentBin);
    return {
      ok: false,
      installed_version: currentVer,
      latest_version: latestTag,
      binary_path: currentBin,
      message: `Update failed: ${(err as Error).message}`,
    };
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors.
    }
  }
}
