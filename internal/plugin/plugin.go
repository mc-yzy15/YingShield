// Package plugin defines the contract by which modules — including
// commercial modules — register with YingShield, and the license
// limits an edition runs under.
//
// Open-core boundary: this package, and every Community Edition
// module, lives in this public AGPL-3.0 repository. Commercial
// module implementations live in a separate private repository,
// implement core.Module against these contracts, and are forked
// from a Community Edition major version plus commercial modules.
// Commercial code must never be copied into this repository, and
// nothing in this package may depend on it: registration is how a
// commercial build plugs its modules in, not the other way round.
package plugin

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"unicode"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// Edition identifies which edition a module or license belongs to.
type Edition string

const (
	// EditionCommunity is the free AGPL-3.0 Community Edition.
	EditionCommunity Edition = "community"
	// EditionCommercial is the paid commercial edition. Its modules
	// are implemented in a private repository, never here.
	EditionCommercial Edition = "commercial"
)

// Valid reports whether e is a known edition.
func (e Edition) Valid() bool {
	return e == EditionCommunity || e == EditionCommercial
}

// String returns the edition name.
func (e Edition) String() string { return string(e) }

// Meta describes a module at registration time, for the panel,
// logs, and edition checks. Name must match the module's Name().
type Meta struct {
	Name    string
	Version string
	Edition Edition
}

// MaxModules bounds registry size. Registration happens at startup
// from trusted code, but a runaway registration loop must not grow
// memory (and the per-request pipeline) without bound.
const MaxModules = 256

// MaxNameLength bounds module names and versions; they reach logs
// and the panel, so they are also restricted to safe characters.
const MaxNameLength = 64

// Registration errors. Callers may match them with errors.Is.
var (
	ErrNilModule      = errors.New("plugin: nil module")
	ErrEmptyName      = errors.New("plugin: module name is empty")
	ErrNameMismatch   = errors.New("plugin: meta name does not match module name")
	ErrInvalidEdition = errors.New("plugin: invalid edition")
	ErrDuplicate      = errors.New("plugin: module already registered")
	ErrInvalidName    = errors.New("plugin: invalid module name")
	ErrRegistryFull   = errors.New("plugin: registry is full")
)

// validName reports whether name is safe for logs, panel and map
// keys: bounded length, no whitespace or control characters (log
// injection), only letters, digits, dot, dash and underscore.
func validName(name string) bool {
	if name == "" || len(name) > MaxNameLength {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

func validVersion(v string) bool {
	if len(v) > MaxNameLength {
		return false
	}
	return !strings.ContainsFunc(v, unicode.IsControl)
}

// moduleName calls m.Name() once, converting a panic or a typed nil
// into ok=false instead of crashing startup.
func moduleName(m core.Module) (name string, ok bool) {
	if m == nil {
		return "", false
	}
	v := reflect.ValueOf(m)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if v.IsNil() {
			return "", false
		}
	}
	defer func() {
		if recover() != nil {
			name, ok = "", false
		}
	}()
	return m.Name(), true
}

type entry struct {
	module core.Module
	meta   Meta
}

// Registry collects modules in registration order. The zero value is
// ready to use. It is safe for concurrent use; registration normally
// happens once at startup, before the pipeline starts serving.
type Registry struct {
	_       noCopy
	mu      sync.RWMutex
	entries []entry
	byName  map[string]int // name -> index into entries
}

// noCopy makes go vet flag copies of a Registry after first use
// (copying the mutex and map would split the registry in two).
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{byName: make(map[string]int)}
}

// Register adds module to the registry under meta. It fails if the
// module is nil, the name is empty or does not match module.Name(),
// the edition is unknown, or a module with the same name is already
// registered. An empty meta.Edition defaults to EditionCommunity.
func (r *Registry) Register(module core.Module, meta Meta) error {
	if r == nil {
		return ErrNilModule
	}
	name, ok := moduleName(module)
	if !ok {
		return ErrNilModule
	}
	if meta.Name == "" {
		return ErrEmptyName
	}
	if !validName(meta.Name) || !validVersion(meta.Version) {
		return fmt.Errorf("%w: %q", ErrInvalidName, meta.Name)
	}
	if meta.Name != name {
		return fmt.Errorf("%w: meta %q, module %q", ErrNameMismatch, meta.Name, name)
	}
	if meta.Edition == "" {
		meta.Edition = EditionCommunity
	}
	if !meta.Edition.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidEdition, meta.Edition)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byName == nil {
		r.byName = make(map[string]int)
	}
	if _, exists := r.byName[meta.Name]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicate, meta.Name)
	}
	if len(r.entries) >= MaxModules {
		return ErrRegistryFull
	}
	r.byName[meta.Name] = len(r.entries)
	r.entries = append(r.entries, entry{module: module, meta: meta})
	return nil
}

// Modules returns the registered modules in registration order.
// The returned slice is a copy; mutating it does not affect the
// registry.
func (r *Registry) Modules() []core.Module {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	modules := make([]core.Module, len(r.entries))
	for i, e := range r.entries {
		modules[i] = e.module
	}
	return modules
}

// Metas returns the registration metadata in registration order.
func (r *Registry) Metas() []Meta {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	metas := make([]Meta, len(r.entries))
	for i, e := range r.entries {
		metas[i] = e.meta
	}
	return metas
}

// Lookup returns the module and metadata registered under name.
func (r *Registry) Lookup(name string) (core.Module, Meta, bool) {
	if r == nil {
		return nil, Meta{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	i, ok := r.byName[name]
	if !ok {
		return nil, Meta{}, false
	}
	e := r.entries[i]
	return e.module, e.meta, true
}

// Len returns the number of registered modules.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.entries)
}
