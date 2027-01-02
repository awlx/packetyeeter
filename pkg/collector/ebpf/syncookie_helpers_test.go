//go:build linux

package ebpf

import (
	"bytes"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// Kernel 6.6 added the SYN cookie helpers as uapi ids 204-207, and libbpf
// headers older than 1.3 do not declare them. The Makefile compiles the
// object without the helpers in that case, so the loader must refuse to
// enable cookies for such an object instead of loading challenges that
// always fail.
func TestScrubSyncookieHelpersGate(t *testing.T) {
	obj, err := bpfFS.ReadFile("c/protector.bpf.o")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("c/protector.bpf.o not built; run `make bpf`")
	}
	if err != nil {
		t.Fatalf("read embedded BPF object: %v", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		t.Fatalf("load BPF spec: %v", err)
	}

	v, ok := spec.Variables["scrub_syncookie_helpers"]
	if !ok {
		t.Fatal("BPF object has no scrub_syncookie_helpers variable")
	}
	var compiled uint8
	if err := v.Get(&compiled); err != nil {
		t.Fatalf("read scrub_syncookie_helpers: %v", err)
	}
	if compiled != 1 {
		t.Logf("object compiled without SYN cookie helpers (YEET_NO_SYNCOOKIE); exercising the refusal path")
	}
	if compiled == 1 {
		if err := requireScrubSyncookieHelpers(spec); err != nil {
			t.Fatalf("gate refused an object compiled with SYN cookie helpers: %v", err)
		}
	}

	// An object whose helpers were compiled out must be refused, with an
	// actionable message; the loader would otherwise set scrub_syncookies=1
	// and load challenges that can never succeed.
	v.Set(uint8(0))
	err = requireScrubSyncookieHelpers(spec)
	if err == nil {
		t.Fatal("gate accepted an object compiled without SYN cookie helpers")
	}
	if !strings.Contains(err.Error(), "libbpf") {
		t.Fatalf("refusal should point at the libbpf headers, got: %v", err)
	}

	// Restore so later reads of the spec in this process stay truthful.
	v.Set(uint8(1))
	if err := requireScrubSyncookieHelpers(spec); err != nil {
		t.Fatalf("gate refused after restore: %v", err)
	}
}
