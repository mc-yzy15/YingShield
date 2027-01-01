package modpkg_test

import (
	"bytes"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

func TestStrictManifest(t *testing.T) {
	fixture := newPKI(t)
	raw, _, _ := module(t, fixture.publisher, fixture.publishingCA)
	for _, test := range []struct {
		name, before, after string
		want                modtrust.Code
	}{
		{"unknown field", `"schema_version":1`, `"schema_version":1,"unknown":0`, modtrust.ContentMismatch},
		{"duplicate field", `"schema_version":1`, `"schema_version":1,"schema_version":1`, modtrust.ContentMismatch},
		{"escaped duplicate nested key", `"path":"LICENSE"`, `"path":"LICENSE","p\u0061th":"LICENSE"`, modtrust.ContentMismatch},
		{"case variant field", `"author":`, `"Author":`, modtrust.ContentMismatch},
		{"missing required size", `"size":12,`, ``, modtrust.ContentMismatch},
		{"null list", `"permissions":[]`, `"permissions":null`, modtrust.ContentMismatch},
		{"sequence overflow", `"release_sequence":1`, `"release_sequence":9007199254740992`, modtrust.ContentMismatch},
		{"sequence integer type", `"release_sequence":1`, `"release_sequence":1e0`, modtrust.ContentMismatch},
		{"unsupported schema version", `"schema_version":1`, `"schema_version":2`, modtrust.Incompatible},
		{"invalid UTF-8", `"test fixture"`, "\"\xff\"", modtrust.ContentMismatch},
		{"lone surrogate", `"test fixture"`, `"\ud800"`, modtrust.ContentMismatch},
		{"trailing object", `"author":"test fixture"`, `"author":"test fixture"} {`, modtrust.ContentMismatch},
		{"reserved windows name", `"path":"LICENSE"`, `"path":"con.txt"`, modtrust.ContentMismatch},
		{"case fold conflict", `"path":"rules.json"`, `"path":"license"`, modtrust.ContentMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !bytes.Contains(raw, []byte(test.before)) {
				t.Fatal("test mutation does not match the fixture")
			}
			_, err := modpkg.ParseManifest(bytes.Replace(raw, []byte(test.before), []byte(test.after), 1))
			code(t, err, test.want)
		})
	}
}
