package scanner

import (
	config "CFScanner/configuration"
	"CFScanner/utils"
	"encoding/csv"
	"fmt"
	"log"
	"os"
)

func (c CSV) Write() {
	resParts := []interface{}{
		c.IP,
		c.MeanDownloadSpeed, c.MeanUploadSpeed,
		c.MeanDownloadLatency, c.MeanUploadLatency,
		c.DownloadMeanJitter, c.UploadMeanJitter,
	}
	tries := len(c.res.Download.Speed)
	for i := 0; i < tries; i++ {
		resParts = append(resParts, c.IP)
	}
	for _, speed := range c.res.Download.Speed {
		resParts = append(resParts, speed)
	}
	for i := 0; i < tries; i++ {
		if i < len(c.res.Upload.Speed) {
			resParts = append(resParts, c.res.Upload.Speed[i])
		} else {
			resParts = append(resParts, -1)
		}
	}
	for _, latency := range c.res.Download.Latency {
		resParts = append(resParts, latency)
	}
	for i := 0; i < tries; i++ {
		if i < len(c.res.Upload.Latency) {
			resParts = append(resParts, c.res.Upload.Latency[i])
		} else {
			resParts = append(resParts, -1)
		}
	}

	WriteCSV(config.CSVInterimResultsPath, resParts)
}

func WriteCSV(file string, result []interface{}) {
	// Open the file for appending the results
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("Failed to open file: %s\n", err)
		return
	}
	defer func(f *os.File) {
		err := f.Close()
		if err != nil {

		}
	}(f)

	// Write the result parts to the file
	w := csv.NewWriter(f)
	if err := w.Write(utils.StringifySlice(result)); err != nil {
		fmt.Printf("Failed to write to file: %s\n", err)
	}
	w.Flush()

}

func (c CSV) Output() {

	log.Printf("%s[OK] %-15s %s avg_down_speed: %7.2fmbps avg_up_speed: %7.4fmbps avg_down_latency: %6.2fms avg_up_latency: %6.2fms avg_down_jitter: %6.2fms avg_up_jitter: %4.2fms%s\n",
		utils.Colors.OKGREEN,
		c.res.IP,
		utils.Colors.OKBLUE,
		c.MeanDownloadSpeed,
		c.MeanUploadSpeed,
		c.MeanDownloadLatency,
		c.MeanUploadLatency,
		c.DownloadMeanJitter,
		c.UploadMeanJitter,
		utils.Colors.ENDC,
	)
}
