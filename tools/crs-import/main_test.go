package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Review H4: importing from an empty (or wrong) tree must fail
// before writing anything, instead of overwriting the embedded
// ruleset with a null rules.json and a fake LICENSE.
func TestRunEmptyTreeFailsWithoutWriting(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)

	tree := filepath.Join(work, "faketree")
	if err := os.MkdirAll(filepath.Join(tree, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Even with a LICENSE present (the review's reproduction), the
	// empty rule set must be rejected and nothing written.
	if err := os.WriteFile(filepath.Join(tree, "LICENSE"), []byte("fake license"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := run(tree); err == nil {
		t.Fatal("empty tree import succeeded, want fail-closed error")
	}
	for _, out := range []string{
		"internal/crsdata/rules.json",
		"internal/crsdata/LICENSE.crs",
		"docs/CRS-IMPORT-REPORT.md",
	} {
		if _, err := os.Stat(filepath.Join(work, out)); !os.IsNotExist(err) {
			t.Fatalf("%s exists after failed import (stat err=%v), want nothing written", out, err)
		}
	}
}

func TestRunMissingTreeFailsWithoutWriting(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)

	if err := run(filepath.Join(work, "no-such-tree")); err == nil {
		t.Fatal("missing tree import succeeded, want fail-closed error")
	}
	if _, err := os.Stat(filepath.Join(work, "internal/crsdata/rules.json")); !os.IsNotExist(err) {
		t.Fatalf("rules.json exists after failed import (stat err=%v)", err)
	}
}
