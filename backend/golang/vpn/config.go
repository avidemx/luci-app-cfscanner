package vpn

import (
	configuration "CFScanner/configuration"
	"CFScanner/utils"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

var logger = []string{"debug",
	"info",
	"warning",
	"error",
	"none"}

func loglevel(level string) string {
	for _, log := range logger {
		if strings.ToLower(level) == log {
			return level
		}
	}
	return logger[4]
}

func createInbound() []Inbound {
	localPortStr := utils.GetFreePort()

	config := Inbound{
		Port:     localPortStr,
		Listen:   "127.0.0.1",
		Tag:      "socks-inbound",
		Protocol: "socks",
		Settings: struct {
			Auth string `json:"auth"`
			UDP  bool   `json:"udp"`
			IP   string `json:"ip"`
		}{"noauth", false, "127.0.0.1"},
		Sniffing: struct {
			Enabled      bool     `json:"enabled"`
			DestOverride []string `json:"destOverride"`
		}{true, []string{"http", "tls"}},
	}
	return []Inbound{config}
}

func createOutbound(C *configuration.Configuration, IP string) []Outbound {
	serverPort, _ := strconv.Atoi(C.Config.AddressPort)
	network := strings.ToLower(strings.TrimSpace(C.Config.Network))
	if network == "" {
		network = "ws"
	}
	security := strings.ToLower(strings.TrimSpace(C.Config.Security))
	if security == "" {
		security = "tls"
	}
	serverName := strings.TrimSpace(C.Config.Sni)
	if serverName == "" {
		serverName = strings.TrimSpace(C.Config.WsHeaderHost)
	}
	modern := UseModernExternalXrayConfig()

	streamSettings := StreamSettings{
		Network:  network,
		Security: security,
	}

	switch network {
	case "ws":
		if modern {
			streamSettings.WSSettings = &WSSettings{
				Host: C.Config.WsHeaderHost,
				Path: C.Config.WsHeaderPath,
			}
		} else {
			streamSettings.WSSettings = &WSSettings{
				Headers: &WSHeaders{
					Host: C.Config.WsHeaderHost,
				},
				Path: C.Config.WsHeaderPath,
			}
		}
	case "grpc":
		streamSettings.GRPCSettings = &GRPCSettings{
			ServiceName: C.Config.WsHeaderPath,
		}
	case "httpupgrade":
		streamSettings.HTTPUpgradeSettings = &HTTPUpgradeSettings{
			Host: C.Config.WsHeaderHost,
			Path: C.Config.WsHeaderPath,
		}
	}

	if security == "tls" {
		alpn := []string{"http/1.1"}
		if network == "grpc" {
			alpn = []string{"h2"}
		}
		streamSettings.TLSSettings = &TLSSettings{
			ServerName:    serverName,
			AllowInsecure: false,
			Fingerprint:   "chrome",
			Alpn:          alpn,
		}
	}

	protocol := strings.ToLower(C.Config.Protocol)
	var settings OutboundSettings

	if modern {
		switch protocol {
		case "trojan":
			settings = OutboundSettings{
				Address:  IP,
				Port:     serverPort,
				Password: C.Config.UserId,
			}
		case "vless":
			settings = OutboundSettings{
				Address:    IP,
				Port:       serverPort,
				ID:         C.Config.UserId,
				Encryption: "none",
			}
		default:
			settings = OutboundSettings{
				Address: IP,
				Port:    serverPort,
				ID:      C.Config.UserId,
			}
			protocol = "vmess"
		}
	} else {
		switch protocol {
		case "trojan":
			settings.Servers = []TrojanServer{{
				Address:  IP,
				Port:     serverPort,
				Password: C.Config.UserId,
			}}
		case "vless":
			settings.VNext = []VNext{{
				Address: IP,
				Port:    serverPort,
				Users: []VLESSUser{{
					ID:         C.Config.UserId,
					Encryption: "none",
				}},
			}}
		default:
			settings.VNext = []VNext{{
				Address: IP,
				Port:    serverPort,
				Users: []User{{
					ID: C.Config.UserId,
				}},
			}}
			protocol = "vmess"
		}
	}

	config := Outbound{
		Protocol:       protocol,
		Settings:       settings,
		StreamSettings: streamSettings,
	}

	return []Outbound{config}
}

// XRayConfig create VPN configuration
func XRayConfig(IP string, testConfig *configuration.Configuration) string {
	config := XRay{
		Log: Log{
			Loglevel: loglevel(testConfig.LogLevel),
		},
		Inbounds:  createInbound(),
		Outbounds: createOutbound(testConfig, IP),
	}

	configByte, err := json.Marshal(config)
	if err != nil {
		log.Fatal("Marshal error", err)
	}

	configPath := fmt.Sprintf("%s/config-%s.json", configuration.DIR, IP)

	err = writeJSONToFile(configByte, configPath)
	if err != nil {
		log.Fatal("Failed to write JSON to file", err)
		return ""
	}

	return configPath
}

func writeJSONToFile(jsonBytes []byte, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	_, err = file.Write(jsonBytes)
	if err != nil {
		return err
	}

	return nil
}
