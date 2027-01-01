package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

func TestModuleCLIUnwired(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"module", "status"}, &output); err != nil || !strings.Contains(output.String(), "unwired") {
		t.Fatalf("module status: %v: %s", err, output.String())
	}
	if err := run([]string{"module", "import", "missing.ysmod", "--policy", "missing.json"}, &output); !errors.Is(err, modtrust.SignerUntrusted) {
		t.Fatalf("module import without anchor: %v", err)
	}
	if err := run([]string{"module", "import", "missing.ysmod", "--insecure"}, &output); !errors.Is(err, modtrust.Incompatible) {
		t.Fatalf("module import recognized an unsafe flag: %v", err)
	}
}
