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

// DownloadSpeedTest conducts a download speed test on ip and returns download speed and download latency
func DownloadSpeedTest(nBytes int, proxies map[string]string, headerTimeout, totalTimeout time.Duration) (float64, float64, error) {
	return DownloadSpeedTestContext(context.Background(), nBytes, proxies, headerTimeout, totalTimeout)
}

// DownloadSpeedTestContext conducts a cancellable download speed test on ip.
func DownloadSpeedTestContext(ctx context.Context, nBytes int, proxies map[string]string, headerTimeout, totalTimeout time.Duration) (float64, float64, error) {
	startTime := time.Now()

	// Create byte slice of nBytes
	data := make([]byte, nBytes)

	// set proxy to request
	var proxy *url.URL
	// set proxies to req header
	for _, v := range proxies {
		proxy, _ = url.Parse(v)
	}

	// Create request
	req, err := http.NewRequestWithContext(ctx, "GET", "https://speed.cloudflare.com/__down", nil)
	if err != nil {
		return 0, 0, fmt.Errorf("error creating request: %v", err)
	}

	// Add bytes query parameter
	q := req.URL.Query()
	q.Add("bytes", strconv.Itoa(nBytes))
	req.URL.RawQuery = q.Encode()

	// Set up client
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

	// Send request and write response to data slice
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, fmt.Errorf("error awaiting download response (header timeout %s, total timeout %s): %w", headerTimeout, totalTimeout, err)
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			fmt.Errorf("error occured when closing response body: %v", err)
		}
	}(resp.Body)

	_, err = io.ReadFull(resp.Body, data)
	if err != nil {
		return 0, 0, fmt.Errorf("error reading download body (total timeout %s): %w", totalTimeout, err)
	}

	// Calculate download time and speed
	totalTime := time.Since(startTime).Seconds()
	cfTime := float64(0)
	serverTiming := resp.Header.Get("Server-Timing")
	if serverTiming != "" {
		timings := strings.Split(serverTiming, "=")
		if len(timings) > 1 {
			cfTiming, err := strconv.ParseFloat(timings[1], 64)
			if err == nil {
				cfTime = cfTiming / 1000.0
			}
		}
	}
	downloadTime := totalTime - cfTime
	downloadSpeed := float64(nBytes) * 8 / (downloadTime * 1000000)

	return downloadSpeed, downloadTime, nil
}
