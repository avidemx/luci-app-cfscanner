package vpn

import (
	"github.com/xtls/xray-core/core"
)

type ScanWorker struct {
	Instance *core.Instance
}

type Log struct {
	Loglevel string `json:"loglevel"`
}

type Inbound struct {
	Port     int    `json:"port"`
	Listen   string `json:"listen"`
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Settings struct {
		Auth string `json:"auth"`
		UDP  bool   `json:"udp"`
		IP   string `json:"ip"`
	} `json:"settings"`
	Sniffing struct {
		Enabled      bool     `json:"enabled"`
		DestOverride []string `json:"destOverride"`
	} `json:"sniffing"`
}

type User struct {
	ID string `json:"id"`
}

type VLESSUser struct {
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
}

type VNext struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   interface{} `json:"users"`
}

type TrojanServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Password string `json:"password"`
}

type OutboundSettings struct {
	VNext   []VNext        `json:"vnext,omitempty"`
	Servers []TrojanServer `json:"servers,omitempty"`
}

type WSSettings struct {
	Headers struct {
		Host string `json:"Host"`
	} `json:"headers"`
	Path string `json:"path"`
}

type TLSSettings struct {
	ServerName    string `json:"serverName"`
	AllowInsecure bool   `json:"allowInsecure"`
}

type StreamSettings struct {
	Network     string      `json:"network"`
	Security    string      `json:"security"`
	WSSettings  WSSettings  `json:"wsSettings"`
	TLSSettings TLSSettings `json:"tlsSettings"`
}

type Outbound struct {
	Protocol       string           `json:"protocol"`
	Settings       OutboundSettings `json:"settings"`
	StreamSettings StreamSettings   `json:"streamSettings"`
}

type XRay struct {
	Log       Log        `json:"log"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Other     struct{}   `json:"other"`
}
