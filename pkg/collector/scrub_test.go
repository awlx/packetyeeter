package collector

import (
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"PacketYeeter/pkg/collector/ebpf"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
)

func TestValidateModeConfig(t *testing.T) {
	scrub := Config{Mode: ebpf.ModeScrub, Interface: "eth0", InsideInterface: "eth1", XDPMode: ebpf.XDPModeAuto}
	host := func(c *Config) { c.Mode = ebpf.ModeHost; c.InsideInterface = "" }
	for name, tc := range map[string]struct {
		mutate   func(*Config)
		ok       bool
		warnings int
	}{
		"host": {host, true, 0},
		"host with default drain": {func(c *Config) {
			host(c)
			c.ReadyzDrain = DefaultReadyzDrain
			c.ReadyzAnalyzerGrace = DefaultReadyzAnalyzerGrace
			c.ScrubSlowPathPPS = DefaultScrubSlowPathPPS
			c.FingerprintInterval = DefaultFingerprintInterval
			c.FingerprintTop = DefaultFingerprintTop
			c.SynCookies = ebpf.SynCookiesOff
			c.SynCookieStyle = ebpf.SynCookieStyleOOS
			c.SynCookieSynPPS = DefaultSynCookieSynPPS
			c.SynCookieTTL = DefaultSynCookieTTL
		}, true, 0},
		"host with fingerprints":    {func(c *Config) { host(c); c.FingerprintInterval = time.Second; c.FingerprintTop = 4 }, true, 2},
		"host with custom drain":    {func(c *Config) { host(c); c.ReadyzDrain = time.Second }, true, 1},
		"host with analyzer grace":  {func(c *Config) { host(c); c.ReadyzAnalyzerGrace = time.Second }, true, 1},
		"negative analyzer grace":   {func(c *Config) { c.ReadyzAnalyzerGrace = -time.Second }, false, 0},
		"analyzer not required":     {func(c *Config) { c.ReadyzAnalyzerGrace = 0 }, true, 0},
		"host with custom slow pps": {func(c *Config) { host(c); c.ScrubSlowPathPPS = 5 }, true, 1},
		"host with inside-if":       {func(c *Config) { host(c); c.InsideInterface = "eth1" }, false, 0},
		"host with allow-generic":   {func(c *Config) { host(c); c.AllowGeneric = true }, false, 0},
		"scrub":                     {func(*Config) {}, true, 0},
		"missing inside":            {func(c *Config) { c.InsideInterface = "" }, false, 0},
		"inside equals outside":     {func(c *Config) { c.InsideInterface = "eth0" }, false, 0},
		"generic not allowed":       {func(c *Config) { c.XDPMode = ebpf.XDPModeGeneric }, false, 0},
		"generic allowed":           {func(c *Config) { c.XDPMode = ebpf.XDPModeGeneric; c.AllowGeneric = true }, true, 0},
		"egress accounting":         {func(c *Config) { c.EgressAccounting = true }, false, 0},
		"fingerprints":              {func(c *Config) { c.FingerprintInterval = time.Second; c.FingerprintTop = 1 }, true, 0},
		"fingerprints off, no top":  {func(c *Config) { c.FingerprintInterval = 0; c.FingerprintTop = 0 }, true, 0},
		"fingerprint interval < 1s": {func(c *Config) { c.FingerprintInterval = 500 * time.Millisecond; c.FingerprintTop = 1 }, false, 0},
		"negative interval":         {func(c *Config) { c.FingerprintInterval = -time.Second; c.FingerprintTop = 1 }, false, 0},
		"fingerprint top 0":         {func(c *Config) { c.FingerprintInterval = time.Second }, false, 0},
		"host with syn cookies":     {func(c *Config) { host(c); c.SynCookies = ebpf.SynCookiesOn }, false, 0},
		"host with cookie tuning": {func(c *Config) {
			host(c)
			c.SynCookieStyle = ebpf.SynCookieStyleReset
			c.SynCookieSynPPS = 5
			c.SynCookieTTL = time.Second
			c.SynCookieMaxPPS = 100
			c.SynCookieTotalSynPPS = 100
		}, true, 5},
		"host with connections":            {func(c *Config) { host(c); c.ScrubConnections = 262144 }, false, 0},
		"connections":                      {func(c *Config) { c.ScrubConnections = 262144 }, true, 0},
		"too few connections":              {func(c *Config) { c.ScrubConnections = 10 }, false, 0},
		"count sample":                     {func(c *Config) { c.ScrubConnections = 262144; c.ScrubConnectionCountSample = 16 }, true, 0},
		"count sample 12":                  {func(c *Config) { c.ScrubConnections = 262144; c.ScrubConnectionCountSample = 12 }, false, 0},
		"count sample without connections": {func(c *Config) { c.ScrubConnectionCountSample = 16 }, true, 1},
		"host with count sample":           {func(c *Config) { host(c); c.ScrubConnectionCountSample = 16 }, true, 1},
		"syn cookies on":                   {func(c *Config) { c.SynCookies = ebpf.SynCookiesOn; c.SynCookieTTL = time.Minute }, true, 0},
		"syn cookies auto": {func(c *Config) {
			c.SynCookies = ebpf.SynCookiesAuto
			c.SynCookieSynPPS = 1
			c.SynCookieTTL = time.Minute
		}, true, 0},
		"syn cookies auto, 0pps":      {func(c *Config) { c.SynCookies = ebpf.SynCookiesAuto; c.SynCookieTTL = time.Minute }, false, 0},
		"syn cookie ttl < 1s":         {func(c *Config) { c.SynCookies = ebpf.SynCookiesOn; c.SynCookieTTL = time.Millisecond }, false, 0},
		"syn cookies off, no ttl":     {func(c *Config) { c.SynCookies = ebpf.SynCookiesOff }, true, 0},
		"handshake lru empty":         {func(c *Config) { c.ScrubHandshakeLRU = "" }, true, 0},
		"handshake lru auto":          {func(c *Config) { c.ScrubHandshakeLRU = ebpf.HandshakeLRUAuto }, true, 0},
		"handshake lru percpu":        {func(c *Config) { c.ScrubHandshakeLRU = ebpf.HandshakeLRUPerCPU }, true, 0},
		"handshake lru common":        {func(c *Config) { c.ScrubHandshakeLRU = ebpf.HandshakeLRUCommon }, true, 0},
		"handshake lru invalid":       {func(c *Config) { c.ScrubHandshakeLRU = "shared" }, false, 0},
		"host with handshake lru":     {func(c *Config) { host(c); c.ScrubHandshakeLRU = ebpf.HandshakeLRUCommon }, true, 1},
		"no sampling":                 {func(c *Config) { c.ScrubHandshakeSample = 1; c.FingerprintSample = 1 }, true, 0},
		"sampling":                    {func(c *Config) { c.ScrubHandshakeSample = 1024; c.FingerprintSample = 16 }, true, 0},
		"handshake sample 3":          {func(c *Config) { c.ScrubHandshakeSample = 3 }, false, 0},
		"handshake sample 2048":       {func(c *Config) { c.ScrubHandshakeSample = 2048 }, false, 0},
		"fingerprint sample 12":       {func(c *Config) { c.FingerprintSample = 12 }, false, 0},
		"host with sample of 1":       {func(c *Config) { host(c); c.ScrubHandshakeSample = 1; c.FingerprintSample = 1 }, true, 0},
		"host with sampling":          {func(c *Config) { host(c); c.ScrubHandshakeSample = 8; c.FingerprintSample = 8 }, true, 2},
		"drop sample 12":              {func(c *Config) { c.FingerprintDropSample = 12 }, false, 0},
		"min syns":                    {func(c *Config) { c.ScrubHandshakeMinSYNs = 1000; c.FingerprintDropSample = 16 }, true, 0},
		"min syns over 1000":          {func(c *Config) { c.ScrubHandshakeMinSYNs = 1001 }, false, 0},
		"host with sampling defaults": {func(c *Config) { host(c); c.ScrubHandshakeMinSYNs, c.FingerprintDropSample = 0, 1 }, true, 0},
		"host with own gate":          {func(c *Config) { host(c); c.ScrubHandshakeMinSYNs, c.FingerprintDropSample = 20, 32 }, true, 2},
		"route cache":                 {func(c *Config) { c.ScrubRouteCache = true }, true, 0},
		"exact totals":                {func(c *Config) { c.FingerprintExactTotals = true }, true, 0},
		"host with exact totals":      {func(c *Config) { host(c); c.FingerprintExactTotals = true }, true, 1},
		"host with route cache":       {func(c *Config) { host(c); c.ScrubRouteCache = true }, true, 1},
		"hardware drops":              {func(c *Config) { c.ScrubHWPredrop = true }, true, 0},
		"host with hardware drops":    {func(c *Config) { host(c); c.ScrubHWPredrop, c.ScrubHWPredropMinPPS = true, 5 }, true, 2},
	} {
		cfg := scrub
		tc.mutate(&cfg)
		warnings, err := validateModeConfig(cfg)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
		if len(warnings) != tc.warnings {
			t.Errorf("%s: warnings = %q, want %d", name, warnings, tc.warnings)
		}
	}
}

func fakeSysctls(values map[string]string) sysctlReader {
	return func(name string) (string, error) {
		v, ok := values[name]
		if !ok {
			return "", errors.New("no such sysctl")
		}
		return v, nil
	}
}

func TestCheckScrubSysctls(t *testing.T) {
	base := map[string]string{
		"net/ipv4/ip_forward":               "1",
		"net/ipv4/conf/eth0.100/forwarding": "1",
		"net/ipv6/conf/all/forwarding":      "1",
		"net/ipv6/conf/eth0.100/forwarding": "1",
		"net/ipv4/conf/all/rp_filter":       "0",
		"net/ipv4/conf/eth0.100/rp_filter":  "2",
	}
	for name, tc := range map[string]struct {
		set  map[string]string
		ipv6 bool
		ok   bool
	}{
		"ok":                       {nil, true, true},
		"ipv4 forwarding off":      {map[string]string{"net/ipv4/ip_forward": "0"}, false, false},
		"ipv4 port forwarding off": {map[string]string{"net/ipv4/conf/eth0.100/forwarding": "0"}, false, false},
		"ipv6 forwarding off":      {map[string]string{"net/ipv6/conf/all/forwarding": "0"}, true, false},
		"ipv6 port forwarding off": {map[string]string{"net/ipv6/conf/eth0.100/forwarding": "0"}, true, false},
		"ipv6 unused":              {map[string]string{"net/ipv6/conf/all/forwarding": "0"}, false, true},
		"strict all":               {map[string]string{"net/ipv4/conf/all/rp_filter": "1", "net/ipv4/conf/eth0.100/rp_filter": "0"}, true, false},
		"strict port":              {map[string]string{"net/ipv4/conf/eth0.100/rp_filter": "1"}, true, false},
		"loose all, strict port":   {map[string]string{"net/ipv4/conf/all/rp_filter": "2", "net/ipv4/conf/eth0.100/rp_filter": "1"}, true, true},
	} {
		values := map[string]string{}
		for k, v := range base {
			values[k] = v
		}
		for k, v := range tc.set {
			values[k] = v
		}
		if err := checkScrubSysctls(fakeSysctls(values), "eth0.100", tc.ipv6); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}

func TestNeedIPv6Forwarding(t *testing.T) {
	cidr := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	linkLocalOnly := map[string][]net.IP{
		"eth0": {net.ParseIP("192.0.2.1"), net.ParseIP("fe80::1")},
		"eth1": {net.ParseIP("10.0.0.1"), net.ParseIP("fe80::2")},
	}
	kernelRoutes := []*net.IPNet{cidr("fe80::/64"), cidr("ff00::/8")}
	for name, tc := range map[string]struct {
		addrs  map[string][]net.IP
		routes []*net.IPNet
		want   bool
	}{
		"ipv4 only":                 {linkLocalOnly, kernelRoutes, false},
		"no routes":                 {linkLocalOnly, nil, false},
		"global on outside":         {map[string][]net.IP{"eth0": {net.ParseIP("2001:db8::1")}, "eth1": nil}, nil, true},
		"global on inside":          {map[string][]net.IP{"eth0": nil, "eth1": {net.ParseIP("2001:db8:1::1")}}, nil, true},
		"link-local next hop route": {linkLocalOnly, append(kernelRoutes, cidr("2001:db8:100::/48")), true},
		"default route (nil dst)":   {linkLocalOnly, append(kernelRoutes, nil), true},
		"default route (::/0)":      {linkLocalOnly, append(kernelRoutes, cidr("::/0")), true},
	} {
		env := ipv6Env{
			addrs: func(iface string) ([]net.IP, error) { return tc.addrs[iface], nil },
			routeDsts: func(iface string) ([]*net.IPNet, error) {
				if iface != "eth1" {
					t.Errorf("%s: routes looked up on %s, want the inside port", name, iface)
				}
				return tc.routes, nil
			},
		}
		got, err := needIPv6Forwarding(env, "eth0", "eth1")
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, tc.want)
		}
	}

	failing := ipv6Env{
		addrs:     func(string) ([]net.IP, error) { return nil, nil },
		routeDsts: func(string) ([]*net.IPNet, error) { return nil, errors.New("netlink down") },
	}
	if _, err := needIPv6Forwarding(failing, "eth0", "eth1"); err == nil {
		t.Error("route lookup failure was not reported")
	}
}

func TestReportLocalAddrsSync(t *testing.T) {
	logger, hook := logrustest.NewNullLogger()
	c := &Collector{Logger: logger}
	full := errors.New("local_addrs full")
	for _, err := range []error{nil, full, full, full, nil, nil} {
		c.reportLocalAddrsSync(err)
	}
	if got := len(hook.AllEntries()); got != 2 {
		t.Fatalf("logged %d entries, want 2 (failure once, recovery once)", got)
	}
}

func TestScrubReadyz(t *testing.T) {
	failing := errors.New("eth1 is down")
	c := &Collector{readinessChecks: []readinessCheck{
		{"xdp_scrub", func() error { return nil }},
		{"inside port", func() error { return failing }},
	}}

	rec := httptest.NewRecorder()
	readyzHandler(c.scrubReady, nil)(rec, httptest.NewRequest("GET", "/readyz", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 503 || !strings.Contains(string(body), "inside port: eth1 is down") {
		t.Fatalf("got %d %q, want 503 naming the failed check", rec.Code, body)
	}

	c.readinessChecks[1].check = func() error { return nil }
	rec = httptest.NewRecorder()
	readyzHandler(c.scrubReady, nil)(rec, httptest.NewRequest("GET", "/readyz", nil))
	if rec.Code != 200 {
		t.Fatalf("got %d, want 200", rec.Code)
	}

	c.draining.Store(true)
	if err := c.scrubReady(); err == nil || !strings.Contains(err.Error(), "draining") {
		t.Fatalf("scrubReady while draining = %v", err)
	}
}

func TestAnalyzerReadiness(t *testing.T) {
	now := time.Unix(1000, 0)
	a := newAnalyzerReadiness(30 * time.Second)
	a.now = func() time.Time { return now }

	if err := a.check(); err == nil || !strings.Contains(err.Error(), "not connected yet") {
		t.Fatalf("before first connect: %v, want not connected yet", err)
	}
	a.set(false) // failed dial before any stream
	if err := a.check(); err == nil {
		t.Fatal("failed first dial reported ready")
	}
	a.set(true)
	if err := a.check(); err == nil || !strings.Contains(err.Error(), "no rules received yet") {
		t.Fatalf("connected without rules: %v, want not ready", err)
	}
	if up, _ := a.status(); up {
		t.Fatal("connected without rules reported up")
	}
	a.markSynced()
	if err := a.check(); err != nil {
		t.Fatalf("synced: %v", err)
	}
	now = now.Add(time.Second)
	a.set(false)
	now = now.Add(29 * time.Second)
	if err := a.check(); err != nil {
		t.Fatalf("within grace: %v", err)
	}
	a.set(false) // repeated failed redials must not restart the grace period
	now = now.Add(time.Second)
	if err := a.check(); err == nil || !strings.Contains(err.Error(), "down for 30s") {
		t.Fatalf("after grace: %v, want down for 30s", err)
	}
	a.set(true)
	if err := a.check(); err == nil {
		t.Fatal("reconnected without rules reported ready past the grace")
	}
	a.markSynced()
	if err := a.check(); err != nil {
		t.Fatalf("reconnected and synced: %v", err)
	}
	if up, down := a.status(); !up || down != 0 {
		t.Fatalf("synced: up=%v down=%s", up, down)
	}

	// An analyzer that accepts the stream and drops it before sending rules
	// (collector capacity) must not keep the node ready by restarting the
	// clock, however long the stream lived.
	lost := now
	a.set(false)
	for range 3 {
		now = now.Add(20 * time.Second)
		a.set(true)
		now = now.Add(time.Minute)
		a.set(false)
	}
	if err := a.check(); err == nil {
		t.Fatal("unsynced streams kept the node ready past the grace")
	}
	if _, down := a.status(); down != now.Sub(lost) {
		t.Fatalf("unsynced streams: down %s, want %s counted from the last synced loss", down, now.Sub(lost))
	}

	// markSynced without an open stream (a late apply) changes nothing.
	a.markSynced()
	if up, _ := a.status(); up {
		t.Fatal("markSynced without a stream reported up")
	}
}

func TestAnalyzerReadinessRefusedStreamAtStartup(t *testing.T) {
	now := time.Unix(1000, 0)
	a := newAnalyzerReadiness(time.Hour)
	a.now = func() time.Time { return now }

	// The analyzer at -max-collectors: the stream opens and is refused at once.
	a.set(true)
	now = now.Add(time.Millisecond)
	a.set(false)
	if err := a.check(); err == nil || !strings.Contains(err.Error(), "not connected yet") {
		t.Fatalf("refused stream: %v, want not ready within the grace", err)
	}
	if err := a.degraded(); err == nil {
		t.Fatal("refused stream: not degraded")
	}
}

func TestAnalyzerDegraded(t *testing.T) {
	start := time.Unix(1000, 0)
	now := start
	a := &analyzerReadiness{now: func() time.Time { return now }, downSince: start}

	now = now.Add(5 * time.Second)
	if up, down := a.status(); up || down != 5*time.Second {
		t.Fatalf("never connected: up=%v down=%s, want false 5s", up, down)
	}
	if err := a.degraded(); err == nil || !strings.Contains(err.Error(), "not connected yet (5s)") {
		t.Fatalf("never connected: %v", err)
	}
	a.set(true)
	if err := a.degraded(); err == nil || !strings.Contains(err.Error(), "analyzer stream connected, no rules received yet (5s)") {
		t.Fatalf("connected without rules: %v", err)
	}
	a.markSynced()
	if up, down := a.status(); !up || down != 0 || a.degraded() != nil {
		t.Fatalf("synced: up=%v down=%s degraded=%v", up, down, a.degraded())
	}
	now = now.Add(time.Second)
	a.set(false)
	now = now.Add(12 * time.Second)
	if err := a.degraded(); err == nil || !strings.Contains(err.Error(), "analyzer stream down for 12s") {
		t.Fatalf("after loss: %v", err)
	}
	// Grace 0 (the default) never gates readiness, however long the stream is down.
	c := &Collector{readinessChecks: []readinessCheck{{"xdp_scrub", func() error { return nil }}}, analyzerReady: a}
	rec := httptest.NewRecorder()
	readyzHandler(c.scrubReady, a.degraded)(rec, httptest.NewRequest("GET", "/readyz", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 || string(body) != "ready\ndegraded: analyzer stream down for 12s\n" {
		t.Fatalf("got %d %q, want 200 with the degraded line", rec.Code, body)
	}

	m := &scrubMetrics{
		stats:    func() (ebpf.ScrubStats, error) { return ebpf.ScrubStats{}, nil },
		ready:    func() error { return nil },
		analyzer: a.status,
		logger:   logrus.New(),
	}
	want := `
# HELP packetyeeter_scrub_analyzer_stream_down_seconds Seconds the analyzer stream has been down (since start-up if no stream ever delivered rules), 0 while up
# TYPE packetyeeter_scrub_analyzer_stream_down_seconds gauge
packetyeeter_scrub_analyzer_stream_down_seconds 12
# HELP packetyeeter_scrub_analyzer_stream_up 1 while the analyzer stream is connected and has delivered its rule set, else 0 (node degraded: no new rules or blocks, filtering continues)
# TYPE packetyeeter_scrub_analyzer_stream_up gauge
packetyeeter_scrub_analyzer_stream_up 0
`
	if err := testutil.CollectAndCompare(m, strings.NewReader(want), "packetyeeter_scrub_analyzer_stream_up", "packetyeeter_scrub_analyzer_stream_down_seconds"); err != nil {
		t.Error(err)
	}
}

func TestScrubReadinessChecksAnalyzer(t *testing.T) {
	names := func(c *Collector) []string {
		var out []string
		for _, rc := range c.scrubReadinessChecks() {
			out = append(out, rc.name)
		}
		return out
	}
	c := &Collector{Config: Config{ReadyzAnalyzerGrace: time.Second}, analyzerReady: newAnalyzerReadiness(time.Second)}
	if got := names(c); !slices.Contains(got, "analyzer") {
		t.Errorf("checks %v, want analyzer included", got)
	}
	c.Config.ReadyzAnalyzerGrace = 0
	if got := names(c); slices.Contains(got, "analyzer") {
		t.Errorf("checks %v with grace 0, want analyzer left out", got)
	}
}

func TestScrubMetrics(t *testing.T) {
	var st ebpf.ScrubStats
	st.Verdicts[0][0] = ebpf.ScrubCounter{Packets: 7, Bytes: 700} // forward/ipv4
	st.SlowPath[ebpf.ScrubSlowTTL] = 3
	st.SlowLimited = 9
	m := &scrubMetrics{
		stats:  func() (ebpf.ScrubStats, error) { return st, nil },
		ready:  func() error { return nil },
		logger: logrus.New(),
	}
	want := `
# HELP packetyeeter_scrub_ready 1 when /readyz reports the scrub node ready, else 0
# TYPE packetyeeter_scrub_ready gauge
packetyeeter_scrub_ready 1
# HELP packetyeeter_scrub_slow_path_limited_total Slow-path packets over -scrub-slow-path-pps, dropped (or passed in monitor mode)
# TYPE packetyeeter_scrub_slow_path_limited_total counter
packetyeeter_scrub_slow_path_limited_total 9
# HELP packetyeeter_scrub_ttl_expired_total Packets arriving with TTL/hop limit <= 1; a rising rate indicates a routing loop
# TYPE packetyeeter_scrub_ttl_expired_total counter
packetyeeter_scrub_ttl_expired_total 3
`
	if err := testutil.CollectAndCompare(m, strings.NewReader(want), "packetyeeter_scrub_ready", "packetyeeter_scrub_slow_path_limited_total", "packetyeeter_scrub_ttl_expired_total"); err != nil {
		t.Error(err)
	}
	if got := testutil.CollectAndCount(m, "packetyeeter_scrub_packets_total"); got != 12 {
		t.Errorf("scrub_packets_total series = %d, want 12 (4 verdicts x 3 families)", got)
	}
	if got := testutil.CollectAndCount(m, "packetyeeter_scrub_slow_path_total"); got != len(ebpf.ScrubSlowReasonNames) {
		t.Errorf("scrub_slow_path_total series = %d, want %d", got, len(ebpf.ScrubSlowReasonNames))
	}
}

func TestReportBudgetWithoutSynCookies(t *testing.T) {
	c := &Collector{Config: Config{Mode: ebpf.ModeHost}}
	b := c.newReportBudget(2)
	ip := net.IPv4(192, 0, 2, 1).To4()
	for i, want := range []bool{true, true, false} {
		if verified, ok := b.admit(c, ip, 1); verified || ok != want {
			t.Fatalf("report %d: verified=%v ok=%v, want ok=%v", i, verified, ok, want)
		}
	}
	if !b.spent() {
		t.Fatal("budget not spent; the walk would go on for nothing")
	}
}

func TestEstimatePending(t *testing.T) {
	for _, tc := range []struct {
		tracked int
		sample  uint32
		want    int
	}{
		{0, 16, 0}, {5, 0, 5}, {5, 1, 5},
		// Too few to tell a flood from a stray lost ACK.
		{1, 1024, 1}, {3, 16, 3},
		{4, 16, 64}, {100, 8, 800},
	} {
		if got := estimatePending(tc.tracked, tc.sample); got != tc.want {
			t.Errorf("estimatePending(%d, %d) = %d, want %d", tc.tracked, tc.sample, got, tc.want)
		}
	}
}

func TestHandshakeSampleIgnoredInHostMode(t *testing.T) {
	c := &Collector{Config: Config{Mode: ebpf.ModeHost, ScrubHandshakeSample: 16}}
	if got := c.handshakeSample(); got != 1 {
		t.Errorf("host mode sample = %d, want 1", got)
	}
}
