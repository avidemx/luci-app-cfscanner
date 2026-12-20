import test from 'node:test';
import assert from 'node:assert/strict';
import { parseProtocolLink } from './linkParser.js';

const SAMPLE_UUID = '11111111-1111-4111-8111-111111111111';

test('parseProtocolLink parses vmess:// base64 JSON with custom SNI and WS path', () => {
  const payload = {
    v: '2',
    ps: 'SG Cloudflare WS',
    add: 'cdn.example.com',
    port: '8443',
    id: SAMPLE_UUID,
    net: 'ws',
    tls: 'tls',
    sni: 'sni.example.com',
    host: 'ws.example.com',
    path: 'vmess-ws',
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
  const res = parseProtocolLink(`vmess://${encoded}`);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.data.name, 'SG Cloudflare WS');
  assert.equal(res.data.protocol, 'vmess');
  assert.equal(res.data.network, 'ws');
  assert.equal(res.data.security, 'tls');
  assert.equal(res.data.uuid, SAMPLE_UUID);
  assert.equal(res.data.host, 'ws.example.com');
  assert.equal(res.data.sni, 'sni.example.com');
  assert.equal(res.data.port, '8443');
  assert.equal(res.data.path, '/vmess-ws');
});

test('parseProtocolLink parses HTTPUpgrade/gRPC links and rejects TCP links', () => {
  const tcpRes = parseProtocolLink(
    `vless://${SAMPLE_UUID}@104.16.0.1:443?type=tcp&security=tls&sni=edge.example.com#VLESS%20TCP`
  );
  assert.equal(tcpRes.ok, false);

  const huRes = parseProtocolLink(
    `vless://${SAMPLE_UUID}@104.16.0.1:443?type=httpupgrade&security=tls&host=hu.example.com&sni=edge.example.com&path=%2Fupgrade#VLESS%20HU`
  );
  assert.equal(huRes.ok, true);
  if (huRes.ok) {
    assert.equal(huRes.data.name, 'VLESS HU');
    assert.equal(huRes.data.protocol, 'vless');
    assert.equal(huRes.data.network, 'httpupgrade');
    assert.equal(huRes.data.security, 'tls');
    assert.equal(huRes.data.host, 'hu.example.com');
    assert.equal(huRes.data.sni, 'edge.example.com');
    assert.equal(huRes.data.path, '/upgrade');
  }

  const grpcRes = parseProtocolLink(
    `vless://${SAMPLE_UUID}@cdn.example.com:443?type=grpc&security=tls&serviceName=my-grpc&sni=grpc.example.com#gRPC%20Node`
  );
  assert.equal(grpcRes.ok, true);
  if (grpcRes.ok) {
    assert.equal(grpcRes.data.network, 'grpc');
    assert.equal(grpcRes.data.path, 'my-grpc');
    assert.equal(grpcRes.data.sni, 'grpc.example.com');
  }
});

test('parseProtocolLink parses trojan:// links and rejects unsupported schemes or reality', () => {
  const trojanRes = parseProtocolLink(
    'trojan://my%20pass@104.18.1.2:443?type=ws&host=ws.trojan.example&path=%2Ftr#Trojan%20WS'
  );
  assert.equal(trojanRes.ok, true);
  if (trojanRes.ok) {
    assert.equal(trojanRes.data.protocol, 'trojan');
    assert.equal(trojanRes.data.uuid, 'my pass');
    assert.equal(trojanRes.data.network, 'ws');
    assert.equal(trojanRes.data.security, 'tls');
    assert.equal(trojanRes.data.host, 'ws.trojan.example');
    assert.equal(trojanRes.data.sni, '');
    assert.equal(trojanRes.data.path, '/tr');
  }

  const realityRes = parseProtocolLink(
    `vless://${SAMPLE_UUID}@example.com:443?type=ws&security=reality#Nope`
  );
  assert.equal(realityRes.ok, false);

  const badScheme = parseProtocolLink('ss://abc@1.2.3.4:8388#SS');
  assert.equal(badScheme.ok, false);
});
