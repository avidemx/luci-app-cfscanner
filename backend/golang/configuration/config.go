package config

import (
	"CFScanner/utils"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func envPath(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

const HTTPSetupGrace = 5 * time.Second

var (
	PROGRAMDIR, _          = filepath.Abs(filepath.Dir(os.Args[0]))
	DIR                    = envPath("CFSCANNER_CONFIG_DIR", filepath.Join(PROGRAMDIR, "config"))
	RESULTDIR              = envPath("CFSCANNER_RESULT_DIR", filepath.Join(PROGRAMDIR, "result"))
	STATEDIR               = envPath("CFSCANNER_STATE_DIR", filepath.Join(DIR, "state"))
	StartDtStr             = time.Now().Format("2006-01-02_15-04-05")
	CSVInterimResultsPath  = filepath.Join(RESULTDIR, StartDtStr+"_result.csv")
	JSONInterimResultsPath = filepath.Join(RESULTDIR, StartDtStr+"_result.json")
	FinalResultsPathSorted = filepath.Join(RESULTDIR, StartDtStr+"_final.txt")
	CheckpointPath         = filepath.Join(STATEDIR, "checkpoint.json")
	RemainingIPsPath       = filepath.Join(STATEDIR, "remaining.iplist")
	ProgressPath           = filepath.Join(STATEDIR, "progress.json")
)

type CheckpointState struct {
	Paused           bool       `json:"paused"`
	TotalIPs         int        `json:"total_ips"`
	ScannedIPs       int        `json:"scanned_ips"`
	SuccessfulIPs    int        `json:"successful_ips"`
	FinalResultsPath string     `json:"final_results_path"`
	CSVInterimPath   string     `json:"csv_interim_path"`
	JSONInterimPath  string     `json:"json_interim_path"`
	Results          [][]string `json:"results"`
}

type ProgressState struct {
	Running       bool `json:"running"`
	Paused        bool `json:"paused"`
	ScannedIPs    int  `json:"scanned_ips"`
	SuccessfulIPs int  `json:"successful_ips"`
	TotalIPs      int  `json:"total_ips"`
}

func WriteJSONAtomic(targetPath string, value interface{}) error {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmpPath := targetPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (C Configuration) PrintInformation() {
	credentialStatus := "not configured"
	if C.Config.UserId != "" {
		credentialStatus = "configured"
	}
	effectiveDlSizeKB := C.Worker.Download.DlSizeKB
	if effectiveDlSizeKB <= 0 {
		effectiveDlSizeKB = C.Worker.Download.MinDlSpeed
	}
	effectiveSNI := C.Config.Sni
	if effectiveSNI == "" {
		effectiveSNI = C.Config.WsHeaderHost
	}
	if strings.EqualFold(C.Config.Security, "none") {
		effectiveSNI = "-"
	}
	fmt.Printf(`-------------------------------------
Configuration :
Protocol : %v%v%v
Transport : %v%v%v
TLS Security : %v%v%v
UUID / Password : %v%v%v
Host / Address : %v%v%v
TLS SNI : %v%v%v
Path / Service : %v%v%v
Address Port : %v%v%v
Upload Test : %v%v%v
Fronting Request Test : %v%v%v
Minimum Download Speed : %v%v%v
Download Size Per IP : %v%v KB%v
Maximum Download Time : %v%v%v
Minimum Upload Speed : %v%v%v
Maximum Upload Time : %v%v%v
Fronting Timeout : %v%v%v
Maximum Download Latency : %v%v%v
Maximum Upload Latency : %v%v%v
HTTP Setup Grace : %v%v%v
Effective Download Header Timeout : %v%v%v
Effective Download Total Timeout : %v%v%v
Effective Upload Header Timeout : %v%v%v
Effective Upload Total Timeout : %v%v%v
Number of Tries : %v%v%v
Xray-core : %v%v%v
Xray-loglevel : %v%v%v
Shuffling : %v%v%v
Per-IP Speedtest : %v%v%v
Writer : %v%v%v
Total Threads : %v%v%v
-------------------------------------
`,
		utils.Colors.OKBLUE, C.Config.Protocol, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.Network, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.Security, utils.Colors.ENDC,
		utils.Colors.OKBLUE, credentialStatus, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.WsHeaderHost, utils.Colors.ENDC,
		utils.Colors.OKBLUE, effectiveSNI, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.WsHeaderPath, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.AddressPort, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.DoUploadTest, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.DoFrontingTest, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Download.MinDlSpeed, utils.Colors.ENDC,
		utils.Colors.OKBLUE, effectiveDlSizeKB, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Download.MaxDlTime, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Upload.MinUlSpeed, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Upload.MaxUlTime, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.FrontingTimeout, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Download.MaxDlLatency, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Upload.MaxUlLatency, utils.Colors.ENDC,
		utils.Colors.OKBLUE, HTTPSetupGrace, utils.Colors.ENDC,
		utils.Colors.OKBLUE, time.Duration(C.Worker.Download.MaxDlLatency*float64(time.Second))+HTTPSetupGrace, utils.Colors.ENDC,
		utils.Colors.OKBLUE, time.Duration((C.Worker.Download.MaxDlTime+C.Worker.Download.MaxDlLatency)*float64(time.Second))+HTTPSetupGrace, utils.Colors.ENDC,
		utils.Colors.OKBLUE, time.Duration(C.Worker.Upload.MaxUlLatency*float64(time.Second))+HTTPSetupGrace, utils.Colors.ENDC,
		utils.Colors.OKBLUE, time.Duration((C.Worker.Upload.MaxUlTime+C.Worker.Upload.MaxUlLatency)*float64(time.Second))+HTTPSetupGrace, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.NTries, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Vpn, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.LogLevel, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Shuffling, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.SerialSpeedtest, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Config.Writer, utils.Colors.ENDC,
		utils.Colors.OKBLUE, C.Worker.Threads, utils.Colors.ENDC,
	)
}

func (C Configuration) CreateTestConfig(configPath string) Configuration {
	if configPath == "" {
		log.Fatalf("Configuration file are not loaded please use the --config or -c flag to use the configuration file.")
	}

	jsonFile, err := os.Open(configPath)
	if err != nil {
		log.Printf("%vError occurred during opening the configuration file.\n%v",
			utils.Colors.WARNING, utils.Colors.ENDC)
		log.Fatal(err)
	}
	defer jsonFile.Close()

	var jsonFileContent struct {
		Protocol string `json:"protocol"`
		Network  string `json:"network"`
		Security string `json:"security"`
		ID       string `json:"id"`
		Password string `json:"password"`
		Host     string `json:"host"`
		Sni      string `json:"sni"`
		Port     string `json:"port"`
		Path     string `json:"path"`
	}
	if err := json.NewDecoder(jsonFile).Decode(&jsonFileContent); err != nil {
		log.Fatalf("invalid scanner configuration: %v", err)
	}

	protocol := strings.ToLower(strings.TrimSpace(jsonFileContent.Protocol))
	if protocol == "" {
		protocol = "vmess"
	}

	network := strings.ToLower(strings.TrimSpace(jsonFileContent.Network))
	if network == "" {
		network = "ws"
	}
	switch network {
	case "ws", "grpc", "httpupgrade":
	default:
		log.Fatalf("unsupported transport %q; use ws, grpc or httpupgrade", network)
	}

	security := strings.ToLower(strings.TrimSpace(jsonFileContent.Security))
	if security == "" {
		security = "tls"
	}
	switch security {
	case "tls", "none":
	default:
		log.Fatalf("unsupported security %q; use tls or none", security)
	}

	credential := strings.TrimSpace(jsonFileContent.ID)
	switch protocol {
	case "vmess", "vless":
	case "trojan":
		credential = jsonFileContent.Password
	default:
		log.Fatalf("unsupported protocol %q; use vmess, trojan or vless", protocol)
	}

	host := strings.TrimSpace(jsonFileContent.Host)
	sni := strings.TrimSpace(jsonFileContent.Sni)
	if host == "" && sni != "" {
		host = sni
	}
	port := strings.TrimSpace(jsonFileContent.Port)
	rawPath := strings.TrimSpace(jsonFileContent.Path)

	if strings.TrimSpace(credential) == "" || host == "" || port == "" {
		log.Fatal("scanner configuration requires a credential, host/address, and port")
	}
	if !strings.Contains(host, ".") {
		log.Fatal("WebSocket/gRPC/HTTPUpgrade Host must be a DNS name")
	}
	if (network == "ws" || network == "httpupgrade") && rawPath == "" {
		log.Fatal("scanner configuration requires a path for WebSocket/HTTPUpgrade")
	}

	effectivePath := rawPath
	if network == "ws" || network == "httpupgrade" {
		effectivePath = "/" + strings.TrimLeft(rawPath, "/")
	} else if network == "grpc" {
		effectivePath = strings.TrimLeft(rawPath, "/")
	}

	C.Config.Protocol = protocol
	C.Config.Network = network
	C.Config.Security = security
	C.Config.UserId = credential
	C.Config.WsHeaderHost = host
	C.Config.Sni = sni
	C.Config.AddressPort = port
	C.Config.WsHeaderPath = effectivePath
	C.PrintInformation()
	return C
}

func CreateInterimResultsFile(interimResultsPath string, nTries int, writer string) error {
	emptyFile, err := os.Create(interimResultsPath)
	if err != nil {
		return fmt.Errorf("failed to create interim results file: %w", err)
	}

	defer emptyFile.Close()

	if strings.ToLower(writer) == "csv" {
		titles := []string{
			"ip",
			"avg_download_speed", "avg_upload_speed",
			"avg_download_latency", "avg_upload_latency",
			"avg_download_jitter", "avg_upload_jitter",
		}

		for i := 1; i <= nTries; i++ {
			titles = append(titles, fmt.Sprintf("ip_%d", i))
		}
		for i := 1; i <= nTries; i++ {
			titles = append(titles, fmt.Sprintf("download_speed_%d", i))
		}
		for i := 1; i <= nTries; i++ {
			titles = append(titles, fmt.Sprintf("upload_speed_%d", i))
		}
		for i := 1; i <= nTries; i++ {
			titles = append(titles, fmt.Sprintf("download_latency_%d", i))
		}
		for i := 1; i <= nTries; i++ {
			titles = append(titles, fmt.Sprintf("upload_latency_%d", i))
		}

		if _, err := fmt.Fprintln(emptyFile, strings.Join(titles, ",")); err != nil {
			return fmt.Errorf("failed to write titles to interim results file: %w", err)
		}
	}
	return nil
}
