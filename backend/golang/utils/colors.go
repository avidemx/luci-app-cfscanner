package utils

import "os"

type COLORS struct {
	OKBLUE  string
	OKGREEN string
	WARNING string
	FAIL    string
	ENDC    string
}

var Colors = COLORS{
	OKBLUE:  "\033[94m",
	OKGREEN: "\033[92m",
	WARNING: "\033[93m",
	FAIL:    "\033[91m",
	ENDC:    "\033[0m",
}

func init() {
	if os.Getenv("NO_COLOR") != "" {
		Colors = COLORS{}
		return
	}
	info, err := os.Stdout.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) == 0 {
		Colors = COLORS{}
	}
}
