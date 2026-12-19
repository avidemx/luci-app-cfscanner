package vpn

import (
	"os"

	"github.com/xtls/xray-core/core"
)

func LoadConfig(filename string) (*core.Config, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	return core.LoadConfig("json", file)
}
