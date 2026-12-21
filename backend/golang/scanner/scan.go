package scanner

import (
	config "CFScanner/configuration"
	"CFScanner/logger"
	"CFScanner/speedtest"
	"CFScanner/utils"
	"CFScanner/vpn"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const maxAutoClearLogLines = 200

var (
	results     [][]string
	resultsMu   sync.Mutex
	writerMu    sync.Mutex
	speedTestMu sync.Mutex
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

func scanner(ctx context.Context, ip string, Config config.Configuration, Worker config.Worker) (*ScanResult, bool) {
	if ctx.Err() != nil {
		return nil, true
	}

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
	tcpDialer := &net.Dialer{Timeout: tcpTimeout}
	tcpConn, tcpErr := tcpDialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, targetPort))
	if tcpErr != nil {
		if ctx.Err() != nil {
			return nil, true
		}
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: "TCP Connect Error",
			Cause:   fmt.Sprintf("port %s unreachable (%v)", targetPort, tcpErr),
		}
		ld.Print()
		return nil, false
	}
	_ = tcpConn.Close()

	if Worker.SerialSpeedtest {
		speedTestMu.Lock()
		defer speedTestMu.Unlock()
	}

	if ctx.Err() != nil {
		return nil, true
	}

	if Worker.Vpn {
		// create config for desired ip
		xrayConfigPath := vpn.XRayConfig(ip, &Config)
		defer os.Remove(xrayConfigPath)
		listen, port, err := vpn.XRayReceiver(xrayConfigPath)
		if err != nil {
			ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Could not read Xray inbound", Cause: err.Error()}
			ld.Print()
			return nil, false
		}
		proxies = vpn.ProxyBind(listen, port)
		process, err = vpn.XRayInstance(xrayConfigPath)
		if err != nil {
			ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Could not start Xray", Cause: err.Error()}
			ld.Print()
			return nil, false
		}
		if err = utils.WaitForPortContext(ctx, listen, port, 5); err != nil {
			_ = process.Close()
			if ctx.Err() != nil {
				return nil, true
			}
			cause := err.Error()
			if xrayErr := strings.TrimSpace(process.Stderr()); xrayErr != "" {
				cause = fmt.Sprintf("%s (xray stderr: %s)", cause, xrayErr)
			}
			ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Xray SOCKS listener did not become ready", Cause: cause}
			ld.Print()
			return nil, false
		}
		defer func() {
			if closeErr := process.Close(); closeErr != nil {
				ld := logger.ScannerManage{Status: logger.ErrorStatus, Message: "Failed to stop Xray", Cause: closeErr.Error()}
				ld.Print()
			}
		}()
	}

	for tryIdx := 0; tryIdx < Config.Config.NTries; tryIdx++ {
		if ctx.Err() != nil {
			return nil, true
		}

		// Fronting test
		if Config.Config.DoFrontingTest {
			fronting := speedtest.FrontingTestContext(ctx, ip, proxies, time.Duration(Config.Config.FrontingTimeout*float64(time.Second)))
			if ctx.Err() != nil {
				return nil, true
			}
			if !fronting {
				return nil, false
			}
		}

		// Check download speed
		if failed, aborted := downloader(ctx, ip, Download, proxies, result, metrics); aborted {
			return nil, true
		} else if failed {
			if Worker.Vpn {
				if xrayErr := strings.TrimSpace(process.Stderr()); xrayErr != "" {
					ld := logger.ScannerManage{IP: ip, Status: logger.FailStatus, Message: "Xray stderr", Cause: xrayErr}
					ld.Print()
				}
			}
			return nil, false
		}

		// upload speed test
		if Config.Config.DoUploadTest {
			if failed, aborted := uploader(ctx, ip, Upload, proxies, result, metrics); aborted {
				return nil, true
			} else if failed {
				if Worker.Vpn {
					if xrayErr := strings.TrimSpace(process.Stderr()); xrayErr != "" {
						ld := logger.ScannerManage{IP: ip, Status: logger.FailStatus, Message: "Xray stderr", Cause: xrayErr}
						ld.Print()
					}
				}
				return nil, false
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

	return result, false
}

func uploader(ctx context.Context, ip string, Upload *config.Upload, proxies map[string]string, result *ScanResult, metrics *scanMetrics) (bool, bool) {
	var err error
	nBytes := Upload.MinUlSpeed * 1000
	if nBytes < 1000 {
		nBytes = 1000
	}
	headerTimeout := time.Duration(Upload.MaxUlLatency*float64(time.Second)) + config.HTTPSetupGrace
	requestTimeout := time.Duration((Upload.MaxUlTime+Upload.MaxUlLatency)*float64(time.Second)) + config.HTTPSetupGrace
	metrics.uploadSpeed, metrics.uploadLatency, err = speedtest.UploadSpeedTestContext(ctx, int(nBytes), proxies,
		headerTimeout, requestTimeout)

	if err != nil {
		if ctx.Err() != nil {
			return true, true
		}
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: logger.UploadError,
			Cause:   err.Error(),
		}
		ld.Print()
		return true, false
	}

	if metrics.uploadLatency >= Upload.MaxUlLatency {
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: logger.UploadLatency,
		}
		ld.Print()
		return true, false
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
		return true, false
	}

	result.Upload.Speed = append(result.Upload.Speed, metrics.uploadSpeed)
	result.Upload.Latency = append(result.Upload.Latency, int(math.Round(metrics.uploadLatency*1000)))

	return false, false
}

func downloader(ctx context.Context, ip string, Download *config.Download, proxies map[string]string, result *ScanResult, metrics *scanMetrics) (bool, bool) {
	dlSizeKB := Download.DlSizeKB
	if dlSizeKB <= 0 {
		dlSizeKB = Download.MinDlSpeed
	}
	nBytes := dlSizeKB * 1000
	if nBytes < 1000 {
		nBytes = 1000
	}
	var err error

	headerTimeout := time.Duration(Download.MaxDlLatency*float64(time.Second)) + config.HTTPSetupGrace
	requestTimeout := time.Duration((Download.MaxDlTime+Download.MaxDlLatency)*float64(time.Second)) + config.HTTPSetupGrace
	metrics.downloadSpeed, metrics.downloadLatency, err = speedtest.DownloadSpeedTestContext(ctx, int(nBytes), proxies,
		headerTimeout, requestTimeout)

	if err != nil {
		if ctx.Err() != nil {
			return true, true
		}
		ld := logger.ScannerManage{
			IP:      ip,
			Status:  logger.FailStatus,
			Message: logger.DownloadError,
			Cause:   err.Error(),
		}
		ld.Print()
		return true, false
	}

	if metrics.downloadLatency >= Download.MaxDlLatency {
		ld := logger.ScannerManage{
			IP:     ip,
			Status: logger.FailStatus,
			Message: fmt.Sprintf("High Download latency %.4f s > %.4f s",
				metrics.downloadLatency, Download.MaxDlLatency),
		}
		ld.Print()

		return true, false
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
		return true, false
	}
	result.Download.Speed = append(result.Download.Speed, metrics.downloadSpeed)
	result.Download.Latency = append(result.Download.Latency, int(math.Round(metrics.downloadLatency*1000)))

	return false, false
}

func scan(ctx context.Context, pauseFlag *int32, Config *config.Configuration, worker *config.Worker, ip string, scannedCount *int64) bool {
	res, aborted := scanner(ctx, ip, *Config, *worker)
	if aborted || atomic.LoadInt32(pauseFlag) != 0 {
		return false
	}

	atomic.AddInt64(scannedCount, 1)

	if res == nil {
		return true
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
	downKbps := fmt.Sprintf("%.2f", meanDownSpeed*1000.0/8.0)
	upKbps := "-"
	if Config.Config.DoUploadTest && meanUploadSpeed >= 0 {
		upKbps = fmt.Sprintf("%.2f", meanUploadSpeed*1000.0/8.0)
	}

	resultsMu.Lock()
	results = append(results, []string{latencyDownloadString, ip, downKbps, upKbps})
	liveSnapshot := copyRows(results)
	if err := saveResults(liveSnapshot, config.FinalResultsPathSorted, true); err != nil {
		fmt.Println("Failed to write live sorted results:", err)
	}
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

	return true
}

func copyRows(src [][]string) [][]string {
	dst := make([][]string, len(src))
	for i, row := range src {
		rowCopy := make([]string, len(row))
		copy(rowCopy, row)
		dst[i] = rowCopy
	}
	return dst
}

func writeRemainingIPsAtomic(targetPath string, remaining []string) error {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}
	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 64*1024)
	for _, ip := range remaining {
		if _, wErr := bw.WriteString(ip + "\n"); wErr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return wErr
		}
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func countFileLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	buf := make([]byte, 32*1024)
	lines := 0
	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			lines += bytes.Count(buf[:n], []byte{'\n'})
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return lines, readErr
		}
	}
	return lines, nil
}

func maybeClearLogFile(path string, maxLines int) (bool, error) {
	if path == "" || maxLines <= 0 {
		return false, nil
	}
	lines, err := countFileLines(path)
	if err != nil || lines < maxLines {
		return false, err
	}
	if err := os.Truncate(path, 0); err != nil {
		return false, err
	}
	return true, nil
}

var (
	earlyPauseOnce sync.Once
	earlyPauseFlag int32
	earlyPauseMu   sync.Mutex
	earlyPauseFunc func()
)

// InitPauseSignal registers the SIGUSR1 handler once at process startup so
// pausing while subnets/checkpoints are still loading never kills the process.
func InitPauseSignal() {
	earlyPauseOnce.Do(func() {
		sigCh := make(chan os.Signal, 4)
		signal.Notify(sigCh, syscall.SIGUSR1)
		go func() {
			for range sigCh {
				atomic.StoreInt32(&earlyPauseFlag, 1)
				earlyPauseMu.Lock()
				fn := earlyPauseFunc
				earlyPauseMu.Unlock()
				if fn != nil {
					fn()
				}
			}
		}()
	})
}

func Start(C config.Configuration, Worker config.Worker, ipList []string, threadsCount int) {
	_ = StartWithResume(C, Worker, ipList, threadsCount, len(ipList), 0, nil)
}

func StartWithResume(
	C config.Configuration,
	Worker config.Worker,
	ipList []string,
	threadsCount, totalIPs, initialScanned int,
	initialResults [][]string,
) bool {
	InitPauseSignal()

	if threadsCount < 1 {
		threadsCount = 1
	}
	if threadsCount > MaxProc {
		threadsCount = MaxProc
	}
	if totalIPs <= 0 {
		totalIPs = initialScanned + len(ipList)
	}

	resultsMu.Lock()
	results = copyRows(initialResults)
	if initialScanned == 0 && len(results) == 0 {
		_ = os.WriteFile(config.FinalResultsPathSorted, []byte{}, 0644)
	} else if len(results) > 0 {
		if err := saveResults(copyRows(results), config.FinalResultsPathSorted, true); err != nil {
			fmt.Println("Failed to write resumed sorted results:", err)
		}
	}
	resultsMu.Unlock()

	if len(ipList) == 0 {
		if initialScanned == 0 {
			fmt.Println("Scanning Failed: no IP detected")
			return false
		}
		resultsMu.Lock()
		finalResults := copyRows(results)
		if len(finalResults) > 0 {
			if err := saveResults(finalResults, config.FinalResultsPathSorted, true); err != nil {
				fmt.Println("Failed to write sorted results:", err)
			}
		}
		succCount := len(results)
		resultsMu.Unlock()
		_ = os.Remove(config.CheckpointPath)
		_ = os.Remove(config.RemainingIPsPath)
		_ = config.WriteJSONAtomic(config.ProgressPath, config.ProgressState{
			Running:       false,
			Paused:        false,
			ScannedIPs:    initialScanned,
			SuccessfulIPs: succCount,
			TotalIPs:      totalIPs,
		})
		return false
	}

	pauseCtx, pauseCancel := context.WithCancel(context.Background())
	defer pauseCancel()

	var pauseFlag int32
	triggerPause := func() {
		atomic.StoreInt32(&pauseFlag, 1)
		pauseCancel()
	}

	earlyPauseMu.Lock()
	earlyPauseFunc = triggerPause
	if atomic.LoadInt32(&earlyPauseFlag) != 0 {
		triggerPause()
	}
	earlyPauseMu.Unlock()

	defer func() {
		earlyPauseMu.Lock()
		earlyPauseFunc = nil
		earlyPauseMu.Unlock()
	}()

	scannedCount := int64(initialScanned)
	writeProgress := func(running, paused bool) {
		resultsMu.Lock()
		succ := len(results)
		resultsMu.Unlock()
		_ = config.WriteJSONAtomic(config.ProgressPath, config.ProgressState{
			Running:       running,
			Paused:        paused,
			ScannedIPs:    int(atomic.LoadInt64(&scannedCount)),
			SuccessfulIPs: succ,
			TotalIPs:      totalIPs,
		})
	}

	writeProgress(true, false)
	logFilePath := strings.TrimSpace(os.Getenv("CFSCANNER_LOG_FILE"))
	stopProgress := make(chan struct{})
	var progressWg sync.WaitGroup
	progressWg.Add(1)
	go func() {
		defer progressWg.Done()
		progressTicker := time.NewTicker(400 * time.Millisecond)
		logTicker := time.NewTicker(250 * time.Millisecond)
		defer progressTicker.Stop()
		defer logTicker.Stop()
		for {
			select {
			case <-progressTicker.C:
				if atomic.LoadInt32(&pauseFlag) == 0 {
					writeProgress(true, false)
				}
			case <-logTicker.C:
				if logFilePath != "" {
					if cleared, _ := maybeClearLogFile(logFilePath, maxAutoClearLogLines); cleared {
						fmt.Printf("%s [LOG] Auto-cleared scan log after reaching %d lines (progress preserved).\n",
							time.Now().Format("2006/01/02 15:04:05"), maxAutoClearLogLines)
					}
				}
			case <-stopProgress:
				return
			}
		}
	}()

	var idxMu sync.Mutex
	nextIdx := 0
	nextIP := func() (string, bool) {
		if atomic.LoadInt32(&pauseFlag) != 0 {
			return "", false
		}
		idxMu.Lock()
		defer idxMu.Unlock()
		if atomic.LoadInt32(&pauseFlag) != 0 || nextIdx >= len(ipList) {
			return "", false
		}
		ip := ipList[nextIdx]
		nextIdx++
		return ip, true
	}

	var abortedMu sync.Mutex
	var abortedIPs []string
	var wg sync.WaitGroup
	for i := 0; i < threadsCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				ip, ok := nextIP()
				if !ok {
					return
				}
				if !scan(pauseCtx, &pauseFlag, &C, &Worker, ip, &scannedCount) {
					abortedMu.Lock()
					abortedIPs = append(abortedIPs, ip)
					abortedMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	close(stopProgress)
	progressWg.Wait()

	if atomic.LoadInt32(&pauseFlag) != 0 {
		idxMu.Lock()
		tail := ipList[nextIdx:]
		idxMu.Unlock()

		abortedMu.Lock()
		remaining := make([]string, 0, len(abortedIPs)+len(tail))
		remaining = append(remaining, abortedIPs...)
		abortedMu.Unlock()
		remaining = append(remaining, tail...)

		if err := writeRemainingIPsAtomic(config.RemainingIPsPath, remaining); err != nil {
			fmt.Println("Failed to write remaining IPs checkpoint:", err)
		}

		resultsMu.Lock()
		snapshot := copyRows(results)
		if len(snapshot) > 0 {
			if err := saveResults(copyRows(snapshot), config.FinalResultsPathSorted, true); err != nil {
				fmt.Println("Failed to save sorted results on pause:", err)
			}
		}
		resultsMu.Unlock()

		scannedNow := int(atomic.LoadInt64(&scannedCount))
		cp := config.CheckpointState{
			Paused:           true,
			TotalIPs:         totalIPs,
			ScannedIPs:       scannedNow,
			SuccessfulIPs:    len(snapshot),
			FinalResultsPath: config.FinalResultsPathSorted,
			CSVInterimPath:   config.CSVInterimResultsPath,
			JSONInterimPath:  config.JSONInterimResultsPath,
			Results:          snapshot,
		}
		if err := config.WriteJSONAtomic(config.CheckpointPath, cp); err != nil {
			fmt.Println("Failed to write pause checkpoint:", err)
		}
		writeProgress(false, true)
		fmt.Printf("\n[PAUSED] Progress saved: %d/%d IPs scanned (%d OK, %d remaining). Click Resume to continue.\n",
			scannedNow, totalIPs, len(snapshot), len(remaining))
		return true
	}

	resultsMu.Lock()
	finalResults := copyRows(results)
	succCount := len(results)
	if len(finalResults) > 0 {
		if err := saveResults(finalResults, config.FinalResultsPathSorted, true); err != nil {
			fmt.Println("Failed to write sorted results:", err)
		}
	}
	resultsMu.Unlock()

	_ = os.Remove(config.CheckpointPath)
	_ = os.Remove(config.RemainingIPsPath)
	_ = config.WriteJSONAtomic(config.ProgressPath, config.ProgressState{
		Running:       false,
		Paused:        false,
		ScannedIPs:    int(atomic.LoadInt64(&scannedCount)),
		SuccessfulIPs: succCount,
		TotalIPs:      totalIPs,
	})
	return false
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

	// write the values atomically to file
	var lines []string
	for _, res := range values {
		lines = append(lines, strings.Join(res, " "))
	}
	data := []byte(strings.Join(lines, "\n") + "\n")
	tmpPath := savePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, savePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	return nil
}
