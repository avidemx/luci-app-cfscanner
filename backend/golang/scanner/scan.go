package scanner

import (
	config "CFScanner/configuration"
	"CFScanner/logger"
	"CFScanner/speedtest"
	"CFScanner/utils"
	"CFScanner/vpn"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	results   [][]string
	resultsMu sync.Mutex
	writerMu  sync.Mutex
)

type scanMetrics struct {
	downloadSpeed   float64
	downloadLatency float64
	uploadSpeed     float64
	uploadLatency   float64
}

type ScanResult struct {
	IP       string
	Download struct {
		Speed   []float64
		Latency []int
	}
	Upload struct {
		Speed   []float64
		Latency []int
	}
}

// Running Possible worker state.
var (
	Running bool
	MaxProc = runtime.NumCPU() * 2 // Max CPU + Thread * 2
)

// const WorkerCount = 48

func scanner(ip string, Config config.Configuration, Worker config.Worker) *ScanResult {

	result := &ScanResult{IP: ip}
	metrics := &scanMetrics{}

	var Upload = &Worker.Upload
	var Download = &Worker.Download

	var proxies map[string]string = nil
	var process vpn.ScanWorker

	targetPort := strings.TrimSpace(Config.Config.AddressPort)
	if targetPort == "" {
		targetPort = "443"
	}
	tcpTimeout := 1500 * time.Millisecond
	if Config.Config.FrontingTimeout > 0 && Config.Config.FrontingTimeout < 1.5 {
		tcpTimeout = time.Duration(Config.Config.FrontingTimeout * float64(time.Second))
	}
	tcpConn, tcpErr := net.DialTimeout("tcp", net.JoinHostPort(ip, targetPort), tcpTimeout)
	if tcpErr != nil {
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: "TCP Connect Error",
			Cause:   fmt.Sprintf("port %s unreachable (%v)", targetPort, tcpErr),
		}
		ld.Print()
		return nil
	}
	_ = tcpConn.Close()

	if Worker.Vpn {
		// create config for desired ip
		xrayConfigPath := vpn.XRayConfig(ip, &Config)
		defer os.Remove(xrayConfigPath)
		listen, port, err := vpn.XRayReceiver(xrayConfigPath)
		if err != nil {
			ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Could not read Xray inbound", Cause: err.Error()}
			ld.Print()
			return nil
		}
		proxies = vpn.ProxyBind(listen, port)
		process, err = vpn.XRayInstance(xrayConfigPath)
		if err != nil {
			ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Could not start Xray", Cause: err.Error()}
			ld.Print()
			return nil
		}
		if err = utils.WaitForPort(listen, port, 5); err != nil {
			_ = process.Close()
			cause := err.Error()
			if xrayErr := strings.TrimSpace(process.Stderr()); xrayErr != "" {
				cause = fmt.Sprintf("%s (xray stderr: %s)", cause, xrayErr)
			}
			ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Xray SOCKS listener did not become ready", Cause: cause}
			ld.Print()
			return nil
		}
		defer func() {
			if closeErr := process.Close(); closeErr != nil {
				ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Failed to stop Xray", Cause: closeErr.Error()}
				ld.Print()
			}
		}()
	}

	for tryIdx := 0; tryIdx < Config.Config.NTries; tryIdx++ {
		// Fronting test

		if Config.Config.DoFrontingTest {
			fronting := speedtest.FrontingTest(ip, proxies, time.Duration(Config.Config.FrontingTimeout*float64(time.Second)))

			if !fronting {
				return nil
			}
		}

		// Check download speed
		if m, done := downloader(ip, Download, proxies, result, metrics); done {
			if Worker.Vpn {
				if xrayErr := strings.TrimSpace(process.Stderr()); xrayErr != "" {
					ld := logger.ScannerManage{IP: ip, Status: logger.FailStatus, Message: "Xray stderr", Cause: xrayErr}
					ld.Print()
				}
			}
			return m
		}

		// upload speed test
		if Config.Config.DoUploadTest {
			if m2, done2 := uploader(ip, Upload, proxies, result, metrics); done2 {
				if Worker.Vpn {
					if xrayErr := strings.TrimSpace(process.Stderr()); xrayErr != "" {
						ld := logger.ScannerManage{IP: ip, Status: logger.FailStatus, Message: "Xray stderr", Cause: xrayErr}
						ld.Print()
					}
				}
				return m2
			}
		}

		dlTimeLatency := math.Round(metrics.downloadLatency * 1000)
		upTimeLatency := math.Round(metrics.uploadLatency * 1000)

		ld := logger.ScannerManage{
			IP:     ip,
			Status: logger.InfoStatus,
			Message: fmt.Sprintf("Download: %7.4fmbps , Upload: %7.4fmbps , UP_Latency: %vms , DL_Latency: %vms",
				metrics.downloadSpeed, metrics.uploadSpeed, upTimeLatency, dlTimeLatency),
		}
		ld.Print()
	}

	return result
}

func uploader(ip string, Upload *config.Upload, proxies map[string]string, result *ScanResult, metrics *scanMetrics) (*ScanResult, bool) {
	var err error
	nBytes := Upload.MinUlSpeed * 1000 * Upload.MaxUlTime
	headerTimeout := time.Duration(Upload.MaxUlLatency*float64(time.Second)) + config.HTTPSetupGrace
	requestTimeout := time.Duration((Upload.MaxUlTime+Upload.MaxUlLatency)*float64(time.Second)) + config.HTTPSetupGrace
	metrics.uploadSpeed, metrics.uploadLatency, err = speedtest.UploadSpeedTest(int(nBytes), proxies,
		headerTimeout, requestTimeout)

	if err != nil {
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: logger.UploadError,
			Cause:   err.Error(),
		}
		ld.Print()
		return nil, true
	}

	if metrics.uploadLatency >= Upload.MaxUlLatency {
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: logger.UploadLatency,
		}
		ld.Print()
		return nil, true
	}

	uploadSpeedKbps := metrics.uploadSpeed / 8 * 1000

	if uploadSpeedKbps <= Upload.MinUlSpeed {
		ld := logger.ScannerManage{
			IP:     ip,
			Status: logger.FailStatus,
			Message: fmt.Sprintf("Upload too slow %f kBps < %f kBps",
				uploadSpeedKbps, Upload.MinUlSpeed),
		}
		ld.Print()
		return nil, true
	}

	result.Upload.Speed = append(result.Upload.Speed, metrics.uploadSpeed)
	result.Upload.Latency = append(result.Upload.Latency, int(math.Round(metrics.uploadLatency*1000)))

	return nil, false
}

func downloader(ip string, Download *config.Download, proxies map[string]string, result *ScanResult, metrics *scanMetrics) (*ScanResult, bool) {
	nBytes := Download.MinDlSpeed * 1000 * Download.MaxDlTime
	var err error

	headerTimeout := time.Duration(Download.MaxDlLatency*float64(time.Second)) + config.HTTPSetupGrace
	requestTimeout := time.Duration((Download.MaxDlTime+Download.MaxDlLatency)*float64(time.Second)) + config.HTTPSetupGrace
	metrics.downloadSpeed, metrics.downloadLatency, err = speedtest.DownloadSpeedTest(int(nBytes), proxies,
		headerTimeout, requestTimeout)

	if err != nil {
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: logger.DownloadError,
			Cause:   err.Error(),
		}
		ld.Print()
		return nil, true

	}

	if metrics.downloadLatency >= Download.MaxDlLatency {
		ld := logger.ScannerManage{
			IP:     ip,
			Status: logger.FailStatus,
			Message: fmt.Sprintf("High Download latency %.4f s > %.4f s",
				metrics.downloadLatency, Download.MaxDlLatency),
		}
		ld.Print()

		return nil, true
	}
	downloadSpeedKBps := metrics.downloadSpeed / 8 * 1000

	if downloadSpeedKBps <= Download.MinDlSpeed {
		ld := logger.ScannerManage{
			IP:     ip,
			Status: logger.FailStatus,
			Message: fmt.Sprintf("Download too slow %.4f kBps < %.4f kBps",
				downloadSpeedKBps, Download.MinDlSpeed),
		}
		ld.Print()
		return nil, true

	}
	result.Download.Speed = append(result.Download.Speed, metrics.downloadSpeed)
	result.Download.Latency = append(result.Download.Latency, int(math.Round(metrics.downloadLatency*1000)))

	return result, false
}

func scan(Config *config.Configuration, worker *config.Worker, ip string) {
	res := scanner(ip, *Config, *worker)

	if res == nil {
		return
	}

	// make downLatencyInt to float64
	downLatencyInt := res.Download.Latency
	downLatency := make([]float64, len(downLatencyInt))
	for i, v := range downLatencyInt {
		downLatency[i] = float64(v)
	}
	downMeanJitter := utils.MeanJitter(downLatency)

	// make uploadLatencyInt to float64
	uploadLatencyInt := res.Upload.Latency
	uploadLatency := make([]float64, len(uploadLatencyInt))
	for i, v := range uploadLatencyInt {
		uploadLatency[i] = float64(v)
	}
	upMeanJitter := -1.0

	if Config.Config.DoUploadTest {
		upMeanJitter = utils.MeanJitter(uploadLatency)
	}

	downSpeed := res.Download.Speed
	meanDownSpeed := utils.Mean(downSpeed)
	meanUploadSpeed := -1.0

	uploadSpeed := res.Upload.Speed
	if Config.Config.DoUploadTest {
		meanUploadSpeed = utils.Mean(uploadSpeed)
	}

	meanDownLatency := utils.Mean(downLatency)
	meanUploadLatency := -1.0
	if Config.Config.DoUploadTest {
		meanUploadLatency = utils.Mean(uploadLatency)
	}

	// change download latency to string type for using it with saveResults func
	latencyDownloadString := strconv.Itoa(int(math.Round(meanDownLatency)))
	resultsMu.Lock()
	results = append(results, []string{latencyDownloadString, ip})
	resultsMu.Unlock()

	var Writer Writer
	switch Config.Config.Writer {
	case "csv":
		Writer = CSV{
			res:                 res,
			IP:                  ip,
			DownloadMeanJitter:  downMeanJitter,
			UploadMeanJitter:    upMeanJitter,
			MeanDownloadSpeed:   meanDownSpeed,
			MeanDownloadLatency: meanDownLatency,
			MeanUploadSpeed:     meanUploadSpeed,
			MeanUploadLatency:   meanUploadLatency,
		}
	case "json":
		Writer = JSON{
			res:                 res,
			IP:                  ip,
			DownloadMeanJitter:  downMeanJitter,
			UploadMeanJitter:    upMeanJitter,
			MeanDownloadSpeed:   meanDownSpeed,
			MeanDownloadLatency: meanDownLatency,
			MeanUploadSpeed:     meanUploadSpeed,
			MeanUploadLatency:   meanUploadLatency,
		}
	default:
		cause := fmt.Errorf("invalid writer type: %s", Config.Config.Writer)
		ld := logger.ScannerManage{
			IP:      "",
			Status:  logger.ErrorStatus,
			Message: nil,
			Cause:   cause.Error(),
		}
		ld.Print()
		os.Exit(1)

	}

	writerMu.Lock()
	Writer.Output()
	Writer.Write()
	writerMu.Unlock()

}
func Start(C config.Configuration, Worker config.Worker, ipList []string, threadsCount int) {
	if threadsCount < 1 {
		threadsCount = 1
	}
	if threadsCount > MaxProc {
		threadsCount = MaxProc
	}
	if len(ipList) == 0 {
		fmt.Println("Scanning Failed: no IP detected")
		return
	}
	resultsMu.Lock()
	results = nil
	resultsMu.Unlock()

	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < threadsCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				scan(&C, &Worker, ip)
			}
		}()
	}
	for _, ip := range ipList {
		jobs <- ip
	}
	close(jobs)
	wg.Wait()

	resultsMu.Lock()
	finalResults := make([][]string, len(results))
	copy(finalResults, results)
	resultsMu.Unlock()
	if len(finalResults) > 0 {
		if err := saveResults(finalResults, config.FinalResultsPathSorted, true); err != nil {
			fmt.Println("Failed to write sorted results:", err)
		}
	}
}

func saveResults(values [][]string, savePath string, shouldSort bool) error {
	// clean the values and make sure the first element is integer
	for i := 0; i < len(values); i++ {
		ms, err := strconv.Atoi(strings.TrimSuffix(values[i][0], " ms"))
		if err != nil {
			return err
		}
		values[i][0] = strconv.Itoa(ms)
	}

	if shouldSort {
		sort.Slice(values, func(i, j int) bool {
			left, _ := strconv.Atoi(values[i][0])
			right, _ := strconv.Atoi(values[j][0])
			return left < right
		})
	}

	// write the values to file
	var lines []string
	for _, res := range values {
		lines = append(lines, strings.Join(res, " "))
	}
	data := []byte(strings.Join(lines, "\n") + "\n")
	err := os.WriteFile(savePath, data, 0644)
	if err != nil {
		return err
	}

	return nil
}
