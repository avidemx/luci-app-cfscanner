export type ScannerProtocol = 'vmess' | 'trojan' | 'vless';
export type ScannerNetwork = 'ws' | 'grpc' | 'httpupgrade';
export type ScannerSecurity = 'tls' | 'none';
export type SubnetSourceMode = 'cloudflare' | 'cloudfront' | 'manual';

export interface AccountProfile {
  id: string;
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

export interface ProfileListResponse {
  activeProfileId: string;
  profiles: AccountProfile[];
}

export interface CidrOption {
  cidr: string;
  ipCount: number;
}

export interface ScannerSettings {
  enabled: '0' | '1';
  active_profile_id: string;
  protocol: ScannerProtocol;
  network: ScannerNetwork;
  security: ScannerSecurity;
  uuid: string;
  host: string;
  sni: string;
  port: string;
  path: string;
  subnets: string;
  subnet_source_mode: SubnetSourceMode;
  selected_cloudflare_cidrs: string[];
  selected_cloudfront_cidrs: string[];
  manual_subnets: string;
  threads: string;
  tries: string;
  shuffle: '0' | '1';
  serial_speedtest: '0' | '1';
  fronting: '0' | '1';
  fronting_timeout: string;
  download_speed: string;
  download_size: string;
  download_time: string;
  download_latency: string;
  upload: '0' | '1';
  upload_speed: string;
  upload_time: string;
  upload_latency: string;
}

export interface SubnetCatalogResponse {
  cloudflare: CidrOption[];
  cloudfront: CidrOption[];
}

export interface StatusResponse {
  running: boolean;
  paused: boolean;
  scanned: number;
  successful: number;
  total: number;
  message: string;
}

export interface ResultsResponse {
  content: string;
  file: string;
}

export interface LogsResponse {
  content: string;
}

export interface ActionResponse {
  ok: boolean;
  message: string;
}

export interface ScanResultRow {
  ip: string;
  latencyMs: number;
  meanDownloadSpeed: number;
  meanUploadSpeed: number;
  meanDownloadLatency: number;
  meanUploadLatency: number;
  downloadMeanJitter: number;
  uploadMeanJitter: number;
}
