package vpn

import (
	configuration "CFScanner/configuration"
	"testing"
)

func TestCreateOutboundTransportsAndSNI(t *testing.T) {
	wsTLSCfg := &configuration.Configuration{
		Config: configuration.ConfigStruct{
			Protocol:     "vless",
			Network:      "ws",
			Security:     "tls",
			UserId:       "11111111-1111-4111-8111-111111111111",
			WsHeaderHost: "edge.example.com",
			Sni:          "bug.example.com",
			AddressPort:  "443",
			WsHeaderPath: "/vless",
		},
	}

	wsTLS := createOutbound(wsTLSCfg, "104.16.0.1")
	if len(wsTLS) != 1 {
		t.Fatalf("expected 1 outbound, got %d", len(wsTLS))
	}
	if wsTLS[0].StreamSettings.Network != "ws" || wsTLS[0].StreamSettings.Security != "tls" {
		t.Fatalf("unexpected ws stream settings: %+v", wsTLS[0].StreamSettings)
	}
	if wsTLS[0].StreamSettings.WSSettings == nil || wsTLS[0].StreamSettings.WSSettings.Path != "/vless" {
		t.Fatalf("expected wsSettings path /vless, got %+v", wsTLS[0].StreamSettings.WSSettings)
	}
	if wsTLS[0].StreamSettings.TLSSettings == nil || wsTLS[0].StreamSettings.TLSSettings.ServerName != "bug.example.com" {
		t.Fatalf("expected custom SNI bug.example.com, got %+v", wsTLS[0].StreamSettings.TLSSettings)
	}
	if wsTLS[0].StreamSettings.TLSSettings.AllowInsecure {
		t.Fatalf("expected AllowInsecure false")
	}

	wsNoneCfg := &configuration.Configuration{
		Config: configuration.ConfigStruct{
			Protocol:     "vmess",
			Network:      "ws",
			Security:     "none",
			UserId:       "11111111-1111-4111-8111-111111111111",
			WsHeaderHost: "edge.example.com",
			AddressPort:  "80",
			WsHeaderPath: "/vmess",
		},
	}
	wsNone := createOutbound(wsNoneCfg, "104.16.0.2")
	if wsNone[0].StreamSettings.TLSSettings != nil {
		t.Fatalf("expected nil tlsSettings when security=none")
	}

	httpUpgradeCfg := &configuration.Configuration{
		Config: configuration.ConfigStruct{
			Protocol:     "vless",
			Network:      "httpupgrade",
			Security:     "tls",
			UserId:       "11111111-1111-4111-8111-111111111111",
			WsHeaderHost: "hu.example.com",
			Sni:          "sni.example.com",
			AddressPort:  "443",
			WsHeaderPath: "/upgrade",
		},
	}
	httpUpgradeOut := createOutbound(httpUpgradeCfg, "104.16.0.4")
	if httpUpgradeOut[0].StreamSettings.HTTPUpgradeSettings == nil || httpUpgradeOut[0].StreamSettings.HTTPUpgradeSettings.Path != "/upgrade" {
		t.Fatalf("expected httpupgrade path /upgrade, got %+v", httpUpgradeOut[0].StreamSettings.HTTPUpgradeSettings)
	}
	if httpUpgradeOut[0].StreamSettings.TLSSettings == nil || httpUpgradeOut[0].StreamSettings.TLSSettings.ServerName != "sni.example.com" {
		t.Fatalf("expected custom SNI sni.example.com")
	}

	grpcCfg := &configuration.Configuration{
		Config: configuration.ConfigStruct{
			Protocol:     "trojan",
			Network:      "grpc",
			Security:     "tls",
			UserId:       "secret",
			WsHeaderHost: "grpc.example.com",
			AddressPort:  "443",
			WsHeaderPath: "my-service",
		},
	}
	grpcOut := createOutbound(grpcCfg, "104.16.0.3")
	if grpcOut[0].StreamSettings.GRPCSettings == nil || grpcOut[0].StreamSettings.GRPCSettings.ServiceName != "my-service" {
		t.Fatalf("expected grpc serviceName my-service, got %+v", grpcOut[0].StreamSettings.GRPCSettings)
	}
	if grpcOut[0].StreamSettings.TLSSettings == nil || grpcOut[0].StreamSettings.TLSSettings.ServerName != "grpc.example.com" {
		t.Fatalf("expected fallback SNI grpc.example.com")
	}
}
