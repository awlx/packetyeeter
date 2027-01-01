//go:build !linux

package ebpf

import (
	"fmt"
	"runtime"
	"time"

	"PacketYeeter/pkg/nic"
)

type LoaderConfig struct {
	Mode         Mode
	Interface    string
	InsideIface  string
	XDPMode      XDPMode
	AllowGeneric bool
	Fingerprints bool
	SynCookies   bool
	HandshakeLRU HandshakeLRU
	Connections  uint32

	ConnectionFloodPPS    uint32
	ConnectionCountSample uint32

	HandshakeSample   uint32
	FingerprintSample uint32

	FingerprintDropSample uint32
	// See loader.go.
	FingerprintExactTotals bool
	HandshakeMinSYNs       uint32
	HandshakeMaxAge        time.Duration

	RouteCache bool
}

type Loader struct {
	iface string
	maps  *Maps
}

func NewLoader(cfg LoaderConfig) *Loader {
	return &Loader{
		iface: cfg.Interface,
	}
}

func (l *Loader) HandshakeSizing() HandshakeSizing { return HandshakeSizing{} }

func (l *Loader) ConnectionSizing() ConnectionSizing { return ConnectionSizing{} }

func (l *Loader) ScrubAttached() error {
	return fmt.Errorf("eBPF collector is only supported on Linux, not %s", runtime.GOOS)
}

func (l *Loader) Load() error {
	return fmt.Errorf("eBPF collector is only supported on Linux, not %s", runtime.GOOS)
}

func (l *Loader) Attach() error {
	return fmt.Errorf("eBPF collector is only supported on Linux, not %s", runtime.GOOS)
}

func (l *Loader) Close() {}

type ScrubPort struct {
	Role        string
	Name        string
	Generic     bool
	Features    *nic.DevFeatures
	FeaturesErr error
}

func (l *Loader) ScrubPorts() []ScrubPort { return nil }

func (l *Loader) GetMaps() *Maps {
	return l.maps
}
