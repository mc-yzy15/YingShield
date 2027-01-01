package decoy_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/decoy"
)

func TestDecoyTemplateV1(t *testing.T) {
	template, ok := decoy.Builtin("ai-tools-v1")
	if !ok {
		t.Fatal("built-in template missing")
	}
	var first, second bytes.Buffer
	for _, destination := range []*bytes.Buffer{&first, &second} {
		if _, err := template.WriteTo(destination); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) || !json.Valid(first.Bytes()) || first.Len() > 4096 {
		t.Fatalf("expected bounded, stable JSON: %q, %q", &first, &second)
	}
	if strings.Contains(first.String(), "://") || !strings.Contains(first.String(), `"assistant-tool-registry"`) {
		t.Fatalf("unexpected synthetic content: %q", &first)
	}
	if _, err := decoy.NewTemplate(strings.Repeat("x", 4097)); err == nil {
		t.Fatal("accepted an oversized template")
	}
}

func TestDecoyBudgetIsLocalAndExpires(t *testing.T) {
	budget := decoy.NewBudget()
	now := time.Unix(1800000000, 0)
	for range 10 {
		if !budget.Allow(now, "example.com", "192.0.2.1") {
			t.Fatal("denied within source quota")
		}
	}
	if budget.Allow(now.Add(time.Second), "example.com", "::ffff:192.0.2.1") {
		t.Fatal("IPv4 alias bypassed source quota")
	}
	if !budget.Allow(now.Add(time.Minute), "example.com", "192.0.2.1") {
		t.Fatal("source quota did not expire")
	}
	if budget.Source(now, "example.com", "192.0.2.1") == budget.Source(now, "example.net", "192.0.2.1") ||
		budget.Source(now, "example.com", "192.0.2.1") == budget.Source(now.Add(24*time.Hour), "example.com", "192.0.2.1") {
		t.Fatal("source pseudonym did not change across zone or day")
	}
	for range 16 {
		if !budget.AcquireWriter() {
			t.Fatal("rejected within writer quota")
		}
	}
	if budget.AcquireWriter() {
		t.Fatal("concurrent writers exceeded quota")
	}
	budget.ReleaseWriter()
	if !budget.AcquireWriter() {
		t.Fatal("writer quota did not recover")
	}
}
