package plugin

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type fakeModule struct{ name string }

func (m fakeModule) Name() string { return m.name }
func (m fakeModule) Inspect(context.Context, *core.RequestContext) core.Decision {
	return core.Decision{Action: core.ActionAllow, Module: m.name}
}

func TestRegisterAndModulesOrder(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(fakeModule{"rules"}, Meta{Name: "rules", Version: "0.1.0", Edition: EditionCommunity}); err != nil {
		t.Fatalf("Register rules: %v", err)
	}
	// Empty edition defaults to community.
	if err := r.Register(fakeModule{"ratelimit"}, Meta{Name: "ratelimit", Version: "0.1.0"}); err != nil {
		t.Fatalf("Register ratelimit: %v", err)
	}
	// A commercial module registers through the same contract; its
	// implementation lives in the private repository.
	if err := r.Register(fakeModule{"ai-detect"}, Meta{Name: "ai-detect", Version: "1.0.0", Edition: EditionCommercial}); err != nil {
		t.Fatalf("Register ai-detect: %v", err)
	}

	modules := r.Modules()
	if len(modules) != 3 {
		t.Fatalf("Modules len = %d, want 3", len(modules))
	}
	for i, want := range []string{"rules", "ratelimit", "ai-detect"} {
		if modules[i].Name() != want {
			t.Errorf("Modules()[%d] = %q, want %q", i, modules[i].Name(), want)
		}
	}
	if r.Len() != 3 {
		t.Errorf("Len = %d, want 3", r.Len())
	}

	metas := r.Metas()
	if metas[1].Edition != EditionCommunity {
		t.Errorf("default edition = %q, want %q", metas[1].Edition, EditionCommunity)
	}
	if metas[2].Edition != EditionCommercial {
		t.Errorf("commercial edition = %q, want %q", metas[2].Edition, EditionCommercial)
	}

	mod, meta, ok := r.Lookup("ai-detect")
	if !ok || mod.Name() != "ai-detect" || meta.Version != "1.0.0" {
		t.Errorf("Lookup ai-detect = %v, %+v, %v", mod, meta, ok)
	}
	if _, _, ok := r.Lookup("missing"); ok {
		t.Error("Lookup missing reported found")
	}
}

func TestRegisterDuplicateName(t *testing.T) {
	r := NewRegistry()
	meta := Meta{Name: "rules", Version: "0.1.0", Edition: EditionCommunity}
	if err := r.Register(fakeModule{"rules"}, meta); err != nil {
		t.Fatalf("first Register: %v", err)
	}
	err := r.Register(fakeModule{"rules"}, meta)
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate Register error = %v, want ErrDuplicate", err)
	}
	if r.Len() != 1 {
		t.Errorf("Len after duplicate = %d, want 1", r.Len())
	}
}

func TestRegisterValidation(t *testing.T) {
	r := NewRegistry()
	cases := []struct {
		name   string
		module core.Module
		meta   Meta
		want   error
	}{
		{"nil module", nil, Meta{Name: "x"}, ErrNilModule},
		{"empty name", fakeModule{"x"}, Meta{}, ErrEmptyName},
		{"name mismatch", fakeModule{"x"}, Meta{Name: "y"}, ErrNameMismatch},
		{"invalid edition", fakeModule{"x"}, Meta{Name: "x", Edition: Edition("enterprise")}, ErrInvalidEdition},
	}
	for _, tc := range cases {
		if err := r.Register(tc.module, tc.meta); !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}
	if r.Len() != 0 {
		t.Errorf("Len after failed registrations = %d, want 0", r.Len())
	}
}

func TestModulesReturnsCopy(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(fakeModule{"rules"}, Meta{Name: "rules"}); err != nil {
		t.Fatal(err)
	}
	modules := r.Modules()
	modules[0] = fakeModule{"tampered"}
	if got := r.Modules()[0].Name(); got != "rules" {
		t.Errorf("registry mutated through returned slice: %q", got)
	}
}

func TestRegistryZeroValue(t *testing.T) {
	var r Registry
	if err := r.Register(fakeModule{"rules"}, Meta{Name: "rules"}); err != nil {
		t.Fatalf("zero-value Register: %v", err)
	}
	if r.Len() != 1 {
		t.Errorf("Len = %d, want 1", r.Len())
	}
}

func TestRegistryConcurrentRegister(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c", "d"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			if err := r.Register(fakeModule{name}, Meta{Name: name}); err != nil {
				t.Errorf("Register %s: %v", name, err)
			}
			_ = r.Modules()
		}(name)
	}
	wg.Wait()
	if r.Len() != 4 {
		t.Errorf("Len = %d, want 4", r.Len())
	}
}

func TestEditionValid(t *testing.T) {
	if !EditionCommunity.Valid() || !EditionCommercial.Valid() {
		t.Error("known editions must be valid")
	}
	if Edition("").Valid() || Edition("enterprise").Valid() {
		t.Error("unknown editions must be invalid")
	}
	if EditionCommunity.String() != "community" || EditionCommercial.String() != "commercial" {
		t.Error("edition strings changed")
	}
}

func TestCommunityLicense(t *testing.T) {
	var lic License = CommunityLicense{}
	if !lic.Valid() {
		t.Error("CommunityLicense must always be valid (no key required)")
	}
	if lic.Edition() != EditionCommunity {
		t.Errorf("Edition = %q, want %q", lic.Edition(), EditionCommunity)
	}
	if lic.Zones() != 1 {
		t.Errorf("Zones = %d, want 1", lic.Zones())
	}

	ce := CommunityLicense{}
	if ce.Hostnames() != 10 {
		t.Errorf("Hostnames = %d, want 10", ce.Hostnames())
	}
	if !ce.PresetsOnly() {
		t.Error("Community Edition must be presets-only")
	}
	if ce.FineGrainedSettings() {
		t.Error("fine-grained settings are commercial-only")
	}
	if CommunityMaxZones != 1 || CommunityMaxHostnames != 10 {
		t.Error("community limit constants changed")
	}
}
