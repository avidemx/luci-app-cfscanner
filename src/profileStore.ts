import crypto from 'node:crypto';
import type {
  AccountProfile,
  ScannerNetwork,
  ScannerProtocol,
  ScannerSecurity,
  ScannerSettings,
} from './types.js';

export const UUID_REGEX = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
export const DNS_HOST_REGEX = /^[A-Za-z0-9.-]+$/;

export interface ProfileState {
  activeProfileId: string;
  profiles: AccountProfile[];
}

export interface ProfileInput {
  id?: string;
  name?: string;
  protocol?: string;
  network?: string;
  security?: string;
  uuid?: string;
  host?: string;
  sni?: string;
  port?: string | number;
  path?: string;
}

export function normalizeProtocol(value: unknown): ScannerProtocol {
  const lower = String(value ?? '').trim().toLowerCase();
  if (lower === 'trojan' || lower === 'vless' || lower === 'vmess') {
    return lower;
  }
  return 'vmess';
}

export function normalizeNetwork(value: unknown): ScannerNetwork {
  const lower = String(value ?? '').trim().toLowerCase();
  if (lower === 'grpc' || lower === 'httpupgrade' || lower === 'ws') {
    return lower;
  }
  return 'ws';
}

export function normalizeSecurity(value: unknown): ScannerSecurity {
  const lower = String(value ?? '').trim().toLowerCase();
  if (lower === 'none') {
    return 'none';
  }
  return 'tls';
}

export function normalizePath(value: unknown, network: ScannerNetwork = 'ws'): string {
  const trimmed = String(value ?? '').trim();
  if (network === 'grpc') return trimmed.replace(/^\/+/, '');
  if (!trimmed) return '';
  return trimmed.startsWith('/') ? trimmed : '/' + trimmed;
}

export function validateProfileInput(
  input: ProfileInput
): { ok: true; data: Omit<AccountProfile, 'id'> } | { ok: false; message: string } {
  const name = String(input.name ?? '').trim();
  if (!name) {
    return { ok: false, message: 'Profile name is required' };
  }
  if (name.length > 64) {
    return { ok: false, message: 'Profile name must be 64 characters or fewer' };
  }

  const protocol = normalizeProtocol(input.protocol);
  const network = normalizeNetwork(input.network);
  const security = normalizeSecurity(input.security);
  const uuid = String(input.uuid ?? '').trim();
  if (protocol === 'vmess' || protocol === 'vless') {
    if (!UUID_REGEX.test(uuid)) {
      return { ok: false, message: 'VMess/VLESS requires a valid UUID' };
    }
  } else if (!uuid) {
    return { ok: false, message: 'Trojan password is required' };
  }

  const sni = String(input.sni ?? '').trim();
  if (sni && (!DNS_HOST_REGEX.test(sni) || !sni.includes('.'))) {
    return { ok: false, message: 'TLS SNI must be a valid DNS name' };
  }

  let host = String(input.host ?? '').trim();
  if (!host && sni) {
    host = sni;
  }
  if (!host || !DNS_HOST_REGEX.test(host) || !host.includes('.')) {
    return { ok: false, message: 'Host / Address must be a valid DNS name' };
  }

  const port = String(input.port ?? '').trim();
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    return { ok: false, message: 'Port must be between 1 and 65535' };
  }

  const path = normalizePath(input.path, network);
  if ((network === 'ws' || network === 'httpupgrade') && !path) {
    return { ok: false, message: 'Path is required for WebSocket / HTTPUpgrade' };
  }

  return {
    ok: true,
    data: {
      name,
      protocol,
      network,
      security,
      uuid,
      host,
      sni,
      port,
      path,
    },
  };
}

export function createProfileId(): string {
  return 'prof_' + crypto.randomBytes(5).toString('hex');
}

export function upsertProfile(
  state: ProfileState,
  input: ProfileInput,
  activate = true
): { ok: true; state: ProfileState; profile: AccountProfile } | { ok: false; message: string } {
  const validated = validateProfileInput(input);
  if (!validated.ok) {
    return validated;
  }

  const targetId = typeof input.id === 'string' ? input.id.trim() : '';
  const nameKey = validated.data.name.toLowerCase();
  const duplicate = state.profiles.find(
    (p) => p.name.toLowerCase() === nameKey && p.id !== targetId
  );
  if (duplicate) {
    return { ok: false, message: `Profile "${validated.data.name}" already exists` };
  }

  if (targetId) {
    const idx = state.profiles.findIndex((p) => p.id === targetId);
    if (idx === -1) {
      return { ok: false, message: 'Profile not found' };
    }
    const updated: AccountProfile = {
      id: targetId,
      ...validated.data,
    };
    const nextProfiles = [...state.profiles];
    nextProfiles[idx] = updated;
    const nextActive = activate || state.activeProfileId === targetId
      ? targetId
      : state.activeProfileId;
    return {
      ok: true,
      profile: updated,
      state: {
        activeProfileId: nextActive,
        profiles: nextProfiles,
      },
    };
  }

  const created: AccountProfile = {
    id: createProfileId(),
    ...validated.data,
  };
  return {
    ok: true,
    profile: created,
    state: {
      activeProfileId: activate ? created.id : state.activeProfileId,
      profiles: [...state.profiles, created],
    },
  };
}

export function selectProfile(
  state: ProfileState,
  id: string
): { ok: true; state: ProfileState; profile: AccountProfile } | { ok: false; message: string } {
  const targetId = id.trim();
  const found = state.profiles.find((p) => p.id === targetId);
  if (!found) {
    return { ok: false, message: 'Selected profile was not found' };
  }
  return {
    ok: true,
    profile: found,
    state: {
      activeProfileId: found.id,
      profiles: [...state.profiles],
    },
  };
}

export function deleteProfile(
  state: ProfileState,
  id: string
): { ok: true; state: ProfileState; activeProfile: AccountProfile | null } | { ok: false; message: string } {
  const targetId = id.trim();
  const exists = state.profiles.some((p) => p.id === targetId);
  if (!exists) {
    return { ok: false, message: 'Profile not found' };
  }

  const nextProfiles = state.profiles.filter((p) => p.id !== targetId);
  let nextActiveId = state.activeProfileId;
  if (nextActiveId === targetId) {
    nextActiveId = nextProfiles[0]?.id ?? '';
  }
  const activeProfile = nextProfiles.find((p) => p.id === nextActiveId) ?? null;
  return {
    ok: true,
    activeProfile,
    state: {
      activeProfileId: activeProfile ? activeProfile.id : '',
      profiles: nextProfiles,
    },
  };
}

export function applyProfileToSettings(
  settings: ScannerSettings,
  profile: AccountProfile | null
): ScannerSettings {
  if (!profile) {
    return {
      ...settings,
      active_profile_id: '',
    };
  }
  return {
    ...settings,
    active_profile_id: profile.id,
    protocol: profile.protocol,
    network: profile.network || 'ws',
    security: profile.security || 'tls',
    uuid: profile.uuid,
    host: profile.host,
    sni: profile.sni || '',
    port: profile.port,
    path: profile.path,
  };
}
