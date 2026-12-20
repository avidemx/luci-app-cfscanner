package speedtest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// UploadSpeedTest conducts a upload speed test on ip and returns upload speed and upload latency
func UploadSpeedTest(nBytes int, proxies map[string]string, headerTimeout, totalTimeout time.Duration) (float64, float64, error) {
	return UploadSpeedTestContext(context.Background(), nBytes, proxies, headerTimeout, totalTimeout)
}

// UploadSpeedTestContext conducts a cancellable upload speed test on ip.
func UploadSpeedTestContext(ctx context.Context, nBytes int, proxies map[string]string, headerTimeout, totalTimeout time.Duration) (float64, float64, error) {
	startTime := time.Now()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://speed.cloudflare.com/__up", strings.NewReader(strings.Repeat("0", nBytes)))
	if err != nil {
		return 0, 0, fmt.Errorf("error creating upload request: %w", err)
	}

	// set proxy to request
	var proxy *url.URL
	// set proxies to req header
	for _, v := range proxies {
		proxy, _ = url.Parse(v)
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxy),
		TLSHandshakeTimeout:   headerTimeout,
		ResponseHeaderTimeout: headerTimeout,
	}
	client := &http.Client{
		Timeout: totalTimeout,
		Transport: transport,
	}
	defer transport.CloseIdleConnections()

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, fmt.Errorf("error awaiting upload response (header timeout %s, total timeout %s): %w", headerTimeout, totalTimeout, err)
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			fmt.Errorf("error occurred when closing upload response body: %w", err)
		}
	}(resp.Body)

	totalTime := time.Since(startTime).Seconds()
	cfTime := float64(0)

	serverTiming := resp.Header.Get("Server-Timing")
	if serverTiming != "" {
		timings := strings.Split(serverTiming, "=")
		if len(timings) > 1 {
			cfTiming, err := strconv.ParseFloat(timings[1], 64)
			if err == nil {
				cfTime = cfTiming / 1000.0
				fmt.Println(cfTime)
			}
		}

	}
	latency := totalTime - cfTime
	var mb float64 = float64(nBytes) * 8 / (1000000.0)
	uploadSpeed := mb / latency

	return uploadSpeed, latency, nil
}
