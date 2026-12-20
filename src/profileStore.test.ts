import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyProfileToSettings,
  deleteProfile,
  selectProfile,
  upsertProfile,
  validateProfileInput,
  type ProfileState,
} from './profileStore.js';
import type { ScannerSettings } from './types.js';

const SAMPLE_UUID_1 = '11111111-1111-4111-8111-111111111111';
const SAMPLE_UUID_2 = '22222222-2222-4222-8222-222222222222';

function makeBaseSettings(): ScannerSettings {
  return {
    enabled: '1',
    active_profile_id: '',
    protocol: 'vmess',
    network: 'ws',
    security: 'tls',
    uuid: '',
    host: '',
    sni: '',
    port: '443',
    path: '/api01',
    subnets: '104.16.0.0/13',
    subnet_source_mode: 'cloudflare',
    selected_cloudflare_cidrs: ['104.16.0.0/13'],
    selected_cloudfront_cidrs: [],
    manual_subnets: '',
    threads: '4',
    tries: '1',
    shuffle: '1',
    serial_speedtest: '1',
    download_speed: '50',
    download_size: '0',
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

test('validateProfileInput rejects invalid fields, supports tcp/sni, and normalizes path', () => {
  const missingName = validateProfileInput({
    name: '  ',
    protocol: 'vmess',
    uuid: SAMPLE_UUID_1,
    host: 'cf.example.com',
    port: '443',
    path: '/vmess',
  });
  assert.equal(missingName.ok, false);

  const badUuid = validateProfileInput({
    name: 'Bad VMess',
    protocol: 'vmess',
    uuid: 'not-a-uuid',
    host: 'cf.example.com',
    port: '443',
    path: '/vmess',
  });
  assert.equal(badUuid.ok, false);

  const okTrojan = validateProfileInput({
    name: 'Trojan SG',
    protocol: 'trojan',
    network: 'ws',
    security: 'tls',
    uuid: 'my-secret-pass',
    host: 'sg.example.com',
    sni: 'bug.example.com',
    port: '8443',
    path: 'trojan-ws',
  });
  assert.equal(okTrojan.ok, true);
  if (okTrojan.ok) {
    assert.equal(okTrojan.data.path, '/trojan-ws');
    assert.equal(okTrojan.data.port, '8443');
    assert.equal(okTrojan.data.sni, 'bug.example.com');
  }

  const okHu = validateProfileInput({
    name: 'VLESS HTTPUpgrade',
    protocol: 'vless',
    network: 'httpupgrade',
    security: 'tls',
    uuid: SAMPLE_UUID_1,
    host: 'edge.example.com',
    sni: 'sni.example.com',
    port: '443',
    path: 'upgrade',
  });
  assert.equal(okHu.ok, true);
  if (okHu.ok) {
    assert.equal(okHu.data.network, 'httpupgrade');
    assert.equal(okHu.data.path, '/upgrade');
    assert.equal(okHu.data.sni, 'sni.example.com');
  }
});

test('upsertProfile creates, prevents duplicate names, and edits existing profile', () => {
  let state: ProfileState = { activeProfileId: '', profiles: [] };

  const add1 = upsertProfile(state, {
    name: 'SG Node',
    protocol: 'vmess',
    uuid: SAMPLE_UUID_1,
    host: 'sg.example.com',
    port: '443',
    path: '/vmess',
  });
  assert.equal(add1.ok, true);
  if (!add1.ok) return;
  state = add1.state;
  assert.equal(state.profiles.length, 1);
  assert.equal(state.activeProfileId, add1.profile.id);

  const dup = upsertProfile(state, {
    name: 'sg node',
    protocol: 'vless',
    uuid: SAMPLE_UUID_2,
    host: 'id.example.com',
    port: '443',
    path: '/vless',
  });
  assert.equal(dup.ok, false);

  const add2 = upsertProfile(state, {
    name: 'ID Node',
    protocol: 'vless',
    uuid: SAMPLE_UUID_2,
    host: 'id.example.com',
    port: '443',
    path: '/vless',
  });
  assert.equal(add2.ok, true);
  if (!add2.ok) return;
  state = add2.state;
  assert.equal(state.profiles.length, 2);
  assert.equal(state.activeProfileId, add2.profile.id);

  const edit1 = upsertProfile(
    state,
    {
      id: add1.profile.id,
      name: 'SG Updated',
      protocol: 'vmess',
      network: 'grpc',
      security: 'tls',
      uuid: SAMPLE_UUID_1,
      host: 'sg2.example.com',
      sni: 'sni2.example.com',
      port: '2053',
      path: 'grpc-svc',
    },
    false
  );
  assert.equal(edit1.ok, true);
  if (!edit1.ok) return;
  state = edit1.state;
  assert.equal(state.activeProfileId, add2.profile.id);
  const edited = state.profiles.find((p) => p.id === add1.profile.id);
  assert.equal(edited?.host, 'sg2.example.com');
  assert.equal(edited?.name, 'SG Updated');
  assert.equal(edited?.network, 'grpc');
  assert.equal(edited?.sni, 'sni2.example.com');
  assert.equal(edited?.path, 'grpc-svc');
});

test('selectProfile and deleteProfile switch active profile and sync settings cleanly', () => {
  let state: ProfileState = { activeProfileId: '', profiles: [] };
  const p1 = upsertProfile(state, {
    name: 'Node A',
    protocol: 'vmess',
    uuid: SAMPLE_UUID_1,
    host: 'a.example.com',
    sni: 'sni-a.example.com',
    port: '443',
    path: '/a',
  });
  assert.equal(p1.ok, true);
  if (!p1.ok) return;
  state = p1.state;

  const p2 = upsertProfile(state, {
    name: 'Node B',
    protocol: 'trojan',
    uuid: 'pass-b',
    host: 'b.example.com',
    port: '443',
    path: '/b',
  });
  assert.equal(p2.ok, true);
  if (!p2.ok) return;
  state = p2.state;

  const sel = selectProfile(state, p1.profile.id);
  assert.equal(sel.ok, true);
  if (!sel.ok) return;
  state = sel.state;
  assert.equal(state.activeProfileId, p1.profile.id);

  const settings = applyProfileToSettings(makeBaseSettings(), sel.profile);
  assert.equal(settings.active_profile_id, p1.profile.id);
  assert.equal(settings.host, 'a.example.com');
  assert.equal(settings.sni, 'sni-a.example.com');

  const del = deleteProfile(state, p1.profile.id);
  assert.equal(del.ok, true);
  if (!del.ok) return;
  state = del.state;
  assert.equal(state.profiles.length, 1);
  assert.equal(state.activeProfileId, p2.profile.id);
  assert.equal(del.activeProfile?.host, 'b.example.com');

  const delLast = deleteProfile(state, p2.profile.id);
  assert.equal(delLast.ok, true);
  if (!delLast.ok) return;
  assert.equal(delLast.state.profiles.length, 0);
  assert.equal(delLast.state.activeProfileId, '');
  assert.equal(delLast.activeProfile, null);
});
