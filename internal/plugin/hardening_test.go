package plugin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type ptrFake struct{ name string }

func (m *ptrFake) Name() string { return m.name }
func (m *ptrFake) Inspect(context.Context, *core.RequestContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

type panicFake struct{}

func (panicFake) Name() string { panic("boom") }
func (panicFake) Inspect(context.Context, *core.RequestContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

func TestRegisterRejectsTypedNilAndPanickingModule(t *testing.T) {
	r := NewRegistry()
	var typedNil *ptrFake
	if err := r.Register(typedNil, Meta{Name: "x"}); !errors.Is(err, ErrNilModule) {
		t.Fatalf("typed nil: err = %v, want ErrNilModule", err)
	}
	if err := r.Register(panicFake{}, Meta{Name: "x"}); !errors.Is(err, ErrNilModule) {
		t.Fatalf("panicking Name: err = %v, want ErrNilModule", err)
	}
	if r.Len() != 0 {
		t.Fatal("failed registrations must not be stored")
	}
}

func TestRegisterRejectsUnsafeNames(t *testing.T) {
	r := NewRegistry()
	for _, name := range []string{"a b", "a\nb", "a/b", strings.Repeat("a", MaxNameLength+1), "名字"} {
		if err := r.Register(fakeModule{name}, Meta{Name: name}); !errors.Is(err, ErrInvalidName) {
			t.Errorf("name %q: err = %v, want ErrInvalidName", name, err)
		}
	}
	if err := r.Register(fakeModule{"ok"}, Meta{Name: "ok", Version: "1\n2"}); !errors.Is(err, ErrInvalidName) {
		t.Errorf("control char version: err = %v, want ErrInvalidName", err)
	}
}

func TestRegistryFullAndNilRegistry(t *testing.T) {
	r := NewRegistry()
	for i := 0; i < MaxModules; i++ {
		name := fmt.Sprintf("m%d", i)
		if err := r.Register(fakeModule{name}, Meta{Name: name}); err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
	}
	if err := r.Register(fakeModule{"one-more"}, Meta{Name: "one-more"}); !errors.Is(err, ErrRegistryFull) {
		t.Fatalf("err = %v, want ErrRegistryFull", err)
	}
	var nilReg *Registry
	if nilReg.Len() != 0 || nilReg.Modules() != nil || nilReg.Metas() != nil {
		t.Fatal("nil registry guards broken")
	}
	if _, _, ok := nilReg.Lookup("x"); ok {
		t.Fatal("nil registry lookup must miss")
	}
	if err := nilReg.Register(fakeModule{"x"}, Meta{Name: "x"}); err == nil {
		t.Fatal("nil registry register must error")
	}
}
