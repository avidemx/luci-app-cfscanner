package vpn

import (
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"
)

type limitedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) < b.max {
		remain := b.max - len(b.buf)
		if len(p) > remain {
			b.buf = append(b.buf, p[:remain]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

type ScanWorker struct {
	Instance *core.Instance
	Cmd      *exec.Cmd
	stderr   *limitedBuffer
}

func (w ScanWorker) Stderr() string {
	if w.stderr == nil {
		return ""
	}
	return w.stderr.String()
}

func (w ScanWorker) Close() error {
	if w.Cmd != nil && w.Cmd.Process != nil {
		_ = w.Cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() {
			done <- w.Cmd.Wait()
		}()
		select {
		case <-done:
			return nil
		case <-time.After(750 * time.Millisecond):
			_ = w.Cmd.Process.Kill()
			<-done
			return nil
		}
	}
	if w.Instance != nil {
		return w.Instance.Close()
	}
	return nil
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
	Address    string         `json:"address,omitempty"`
	Port       int            `json:"port,omitempty"`
	ID         string         `json:"id,omitempty"`
	Encryption string         `json:"encryption,omitempty"`
	Password   string         `json:"password,omitempty"`
	VNext      []VNext        `json:"vnext,omitempty"`
	Servers    []TrojanServer `json:"servers,omitempty"`
}

type WSHeaders struct {
	Host string `json:"Host,omitempty"`
}

type WSSettings struct {
	Host    string     `json:"host,omitempty"`
	Headers *WSHeaders `json:"headers,omitempty"`
	Path    string     `json:"path"`
}

type TLSSettings struct {
	ServerName    string   `json:"serverName"`
	AllowInsecure bool     `json:"allowInsecure"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	Alpn          []string `json:"alpn,omitempty"`
}

type GRPCSettings struct {
	ServiceName string `json:"serviceName,omitempty"`
}

type HTTPUpgradeSettings struct {
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
}

type StreamSettings struct {
	Network             string               `json:"network"`
	Security            string               `json:"security"`
	WSSettings          *WSSettings          `json:"wsSettings,omitempty"`
	GRPCSettings        *GRPCSettings        `json:"grpcSettings,omitempty"`
	HTTPUpgradeSettings *HTTPUpgradeSettings `json:"httpupgradeSettings,omitempty"`
	TLSSettings         *TLSSettings         `json:"tlsSettings,omitempty"`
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
	Other     *struct{}  `json:"other,omitempty"`
}
