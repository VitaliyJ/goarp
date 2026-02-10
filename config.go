package goarp

import (
	"flag"
	"strings"
	"time"
)

const (
	defaultInterfaceName = "eth0"
	defaultTarget        = "192.168.0.2"
	defaultHost          = "192.168.0.1"
	defaultSnapshotLen   = 65536
	defaultErrTimeout    = 30 * time.Second
)

type Config struct {
	iface       string
	target      string
	host        string
	snapshotLen int32
	errTimeout  time.Duration
}

func ReadConfig() Config {
	i := flag.String("i", defaultInterfaceName, "Name of the interface to capture")
	target := flag.String("t", defaultTarget, "IPv4 address of a target")
	host := flag.String("H", defaultHost, "IPv4 address of a router")
	snapshotLen := flag.Int("s", defaultSnapshotLen, "Snapshot length")
	errTimeout := flag.Duration("et", defaultErrTimeout, "Error timeout")

	flag.Parse()

	return Config{
		iface:       *i,
		target:      strings.TrimSpace(*target),
		host:        strings.TrimSpace(*host),
		snapshotLen: int32(*snapshotLen),
		errTimeout:  *errTimeout,
	}
}

func (c Config) InterfaceName() string {
	return c.iface
}

func (c Config) Target() string {
	return c.target
}

func (c Config) Host() string {
	return c.host
}

func (c Config) SnapshotLen() int32 {
	return c.snapshotLen
}

func (c Config) ErrTimeout() time.Duration {
	return c.errTimeout
}
