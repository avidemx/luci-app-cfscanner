package main

import (
	configuration "CFScanner/configuration"
	"CFScanner/scanner"
	"CFScanner/utils"
	"CFScanner/vpn"
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/spf13/cobra"
	"log"
	"math/rand"
	"os"
	"strings"
	"time"
)

func loadRemainingIPs(filePath string) ([]string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var ips []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			ips = append(ips, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return ips, nil
}

func run() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:     os.Args[0],
		Short:   codename,
		Version: version,
		Run: func(cmd *cobra.Command, args []string) {
			scanner.InitPauseSignal()
			fmt.Println(VersionStatement())

			if Vpn {
				utils.CreateDir(configuration.DIR)
			}

			utils.CreateDir(configuration.RESULTDIR)
			utils.CreateDir(configuration.STATEDIR)

			// set file output type
			var outputType string
			if writerType == "csv" {
				outputType = configuration.CSVInterimResultsPath
			}
			if writerType == "json" {
				outputType = configuration.JSONInterimResultsPath
			}

			threadsCount := threads
			var totalIPs int
			var initialScanned int
			var initialResults [][]string
			var loadedSubnets []string

			if resumeScan {
				cpData, err := os.ReadFile(configuration.CheckpointPath)
				if err != nil {
					log.Fatalf("Failed to read pause checkpoint (%s): %v", configuration.CheckpointPath, err)
				}
				var cp configuration.CheckpointState
				if err := json.Unmarshal(cpData, &cp); err != nil {
					log.Fatalf("Invalid pause checkpoint: %v", err)
				}
				if !cp.Paused {
					log.Fatal("Saved checkpoint is not in paused state")
				}
				if cp.FinalResultsPath != "" {
					configuration.FinalResultsPathSorted = cp.FinalResultsPath
				}
				if cp.CSVInterimPath != "" {
					configuration.CSVInterimResultsPath = cp.CSVInterimPath
				}
				if cp.JSONInterimPath != "" {
					configuration.JSONInterimResultsPath = cp.JSONInterimPath
				}
				if writerType == "csv" {
					outputType = configuration.CSVInterimResultsPath
				} else if writerType == "json" {
					outputType = configuration.JSONInterimResultsPath
				}

				remIPs, err := loadRemainingIPs(configuration.RemainingIPsPath)
				if err != nil {
					log.Fatalf("Failed to read remaining IPs (%s): %v", configuration.RemainingIPsPath, err)
				}
				bigIPList = remIPs
				totalIPs = cp.TotalIPs
				if totalIPs <= 0 {
					totalIPs = cp.ScannedIPs + len(remIPs)
				}
				initialScanned = cp.ScannedIPs
				initialResults = cp.Results
			} else {
				_ = os.Remove(configuration.CheckpointPath)
				_ = os.Remove(configuration.RemainingIPsPath)
				_ = os.Remove(configuration.ProgressPath)

				if err := configuration.CreateInterimResultsFile(outputType, nTries, writerType); err != nil {
					fmt.Printf("Error creating interim results file: %v\n", err)
				}

				var LIST []string
				LIST = IOScanner(LIST)
				for _, entry := range LIST {
					if trimmed := strings.TrimSpace(entry); trimmed != "" {
						loadedSubnets = append(loadedSubnets, trimmed)
					}
				}

				bigIPList = utils.IPParser(LIST)
				if shuffle {
					rand.Shuffle(len(bigIPList), func(i, j int) {
						bigIPList[i], bigIPList[j] = bigIPList[j], bigIPList[i]
					})
				}

				totalIPs = utils.TotalIps(bigIPList)
				if totalIPs <= 0 {
					log.Fatal("Scanning Failed : No IP detected")
				}
			}

			config := configuration.Configuration{
				Config: configuration.ConfigStruct{
					FrontingTimeout: frontingTimeout,
					NTries:          nTries,
					Writer:          writerType,
					TestBool: configuration.TestBool{
						DoUploadTest:   doUploadTest,
						DoFrontingTest: fronting,
					},
				},

				Worker: configuration.Worker{
					Threads:         threads,
					Vpn:             Vpn,
					SerialSpeedtest: serialSpeedtest,
					Download: configuration.Download{
						MinDlSpeed:   minDLSpeed,
						MaxDlTime:    maxDLTime,
						MaxDlLatency: maxDLLatency,
						DlSizeKB:     downloadSizeKB,
					},
					Upload: configuration.Upload{
						MinUlSpeed:   minULSpeed,
						MaxUlTime:    maxULTime,
						MaxUlLatency: maxULLatency,
					},
				},

				Shuffling: shuffle,
				LogLevel:  Loglevel,
			}

			// Create Configuration file & append vpn fields
			config = config.CreateTestConfig(configPath)

			timer := time.Now()
			if config.Worker.Vpn {
				vpn.XRayVersion()
			}
			if resumeScan {
				fmt.Printf("Resuming scan: %d/%d IPs already scanned (%d OK), %d remaining IPs.\n\n",
					initialScanned, totalIPs, len(initialResults), len(bigIPList))
			} else {
				if len(loadedSubnets) <= 20 {
					fmt.Printf("Active Subnets (%d entries): %s\n", len(loadedSubnets), strings.Join(loadedSubnets, ", "))
				} else {
					fmt.Printf("Active Subnets (%d entries)\n", len(loadedSubnets))
				}
				fmt.Printf("Starting to scan %d IPs.\n\n", totalIPs)
			}

			// Begin scanning process
			paused := scanner.StartWithResume(config, config.Worker, bigIPList, threadsCount, totalIPs, initialScanned, initialResults)
			if !paused {
				fmt.Println("Results Written in :", outputType)
				fmt.Println("Sorted IPS Written in :", configuration.FinalResultsPathSorted)
				fmt.Println("Time Elapse :", time.Since(timer))
			}
		},
	}
	return rootCmd
}

func IOScanner(LIST []string) []string {
	file, _ := utils.Exists(subnets)

	if file && subnets != "" {
		subnetFilePath := subnets
		subnetFile, err := os.Open(subnetFilePath)
		if err != nil {
			log.Fatal(err)
		}
		defer func(subnetFile *os.File) {
			err := subnetFile.Close()
			if err != nil {

			}
		}(subnetFile)

		newScanner := bufio.NewScanner(subnetFile)
		for newScanner.Scan() {
			LIST = append(LIST, strings.TrimSpace(newScanner.Text()))
		}
		if err := newScanner.Err(); err != nil {
			log.Fatal(err)
		}

	} else {
		// type conversion of string subnet to []string
		var subnet []string
		subnet = append(subnet, subnets)

		ips := utils.IPParser(subnet)

		LIST = append(LIST, ips...)

	}
	return LIST
}
