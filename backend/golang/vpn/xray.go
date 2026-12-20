package vpn

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	// The following are necessary as they register handlers in their init functions.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"

	// Other optional features.
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/dns/fakedns"
	_ "github.com/xtls/xray-core/app/metrics"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"

	// Fix dependency cycle caused by core import in internet package.
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"

	// Inbound and outbound proxies.
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/dns"
	_ "github.com/xtls/xray-core/proxy/dokodemo"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/loopback"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard"

	// Transports.
	_ "github.com/xtls/xray-core/transport/internet/domainsocket"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/http"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	// Transport headers.
	_ "github.com/xtls/xray-core/transport/internet/headers/http"
	_ "github.com/xtls/xray-core/transport/internet/headers/tls"

	// JSON & config loading.
	_ "github.com/xtls/xray-core/main/json"
	_ "github.com/xtls/xray-core/main/confloader/external"
)

var (
	modernXrayOnce sync.Once
	modernXrayFlag bool
)

// FindExternalXray returns the path to a standalone official xray binary if installed.
func FindExternalXray() string {
	candidates := []string{"/usr/bin/xray", "/usr/local/bin/xray"}
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return candidate
		}
	}
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	return ""
}

// UseModernExternalXrayConfig returns true when an external Xray binary v24+ is present,
// which supports flat outbound settings and independent wsSettings.host without deprecation warnings.
func UseModernExternalXrayConfig() bool {
	modernXrayOnce.Do(func() {
		extPath := FindExternalXray()
		if extPath == "" {
			return
		}
		out, err := exec.Command(extPath, "version").Output()
		if err != nil {
			return
		}
		firstLine := strings.Split(strings.TrimSpace(string(out)), "\n")[0]
		for _, tok := range strings.Fields(firstLine) {
			dot := strings.IndexByte(tok, '.')
			if dot <= 0 {
				continue
			}
			major, err := strconv.Atoi(tok[:dot])
			if err == nil {
				modernXrayFlag = major >= 24
				return
			}
		}
	})
	return modernXrayFlag
}

func XRayInstance(configPath string) (ScanWorker, error) {
	if extPath := FindExternalXray(); extPath != "" {
		cmd := exec.Command(extPath, "run", "-c", configPath)
		errBuf := &limitedBuffer{max: 1024}
		cmd.Stdout = io.Discard
		cmd.Stderr = errBuf
		if err := cmd.Start(); err != nil {
			return ScanWorker{}, fmt.Errorf("failed to start external xray (%s): %w", extPath, err)
		}
		return ScanWorker{Cmd: cmd, stderr: errBuf}, nil
	}

	config, err := LoadConfig(configPath)
	if err != nil {
		return ScanWorker{}, err
	}

	instance, err := core.New(config)
	if err != nil {
		return ScanWorker{}, err
	}

	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return ScanWorker{}, err
	}

	return ScanWorker{Instance: instance}, nil
}

func ProxyBind(listen string, port int) map[string]string {
	return map[string]string{
		"http":  fmt.Sprintf("socks5://%s:%d", listen, port),
		"https": fmt.Sprintf("socks5://%s:%d", listen, port),
	}
}

func XRayVersion() {
	if extPath := FindExternalXray(); extPath != "" {
		out, err := exec.Command(extPath, "version").Output()
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 {
				fmt.Printf("External Xray (%s): %s\n", extPath, lines[0])
				return
			}
		}
	}
	fmt.Println(core.VersionStatement())
}

func XRayReceiver(configPath string) (string, int, error) {
	xrayConfFile, err := os.Open(configPath)
	if err != nil {
		return "", 0, err
	}
	defer xrayConfFile.Close()

	var xrayConf struct {
		Inbounds []struct {
			Listen string `json:"listen"`
			Port   int    `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.NewDecoder(xrayConfFile).Decode(&xrayConf); err != nil {
		return "", 0, err
	}
	if len(xrayConf.Inbounds) == 0 || xrayConf.Inbounds[0].Listen == "" ||
		xrayConf.Inbounds[0].Port < 1 || xrayConf.Inbounds[0].Port > 65535 {
		return "", 0, fmt.Errorf("invalid Xray SOCKS inbound configuration")
	}

	return xrayConf.Inbounds[0].Listen, xrayConf.Inbounds[0].Port, nil
}
