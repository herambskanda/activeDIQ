package authz

import (
	"errors"
	"fmt"
	"sync"
)

// ScopeClass says where a permission is exercised (ADR-0009 §1). It has no default: the zero value
// is invalid, so a declaration that forgets it is refused rather than read as tenant.
type ScopeClass uint8

const (
	// ScopeTenant is exercised inside one tenant: tenant roles and delegation scopes may hold it.
	ScopeTenant ScopeClass = iota + 1
	// ScopePlatform changes the installation or the tenant's tier of risk. Only a platform
	// assignment may hold it; no Role, delegation scope or token does.
	ScopePlatform
)

// Valid reports whether c is a declared class.
func (c ScopeClass) Valid() bool { return c == ScopeTenant || c == ScopePlatform }

func (c ScopeClass) String() string {
	switch c {
	case ScopeTenant:
		return "tenant"
	case ScopePlatform:
		return "platform"
	}
	return "invalid"
}

// ErrScopeClass means a scope-class declaration was invalid or contradicted an earlier one.
var ErrScopeClass = errors.New("authz: invalid scope class declaration")

var scopeClasses = struct {
	sync.RWMutex
	m map[Permission]ScopeClass
}{m: map[Permission]ScopeClass{}}

// RegisterScopeClass declares the scope class of p. It is called at process start by the operation
// catalogue (operation.NewRegistry) and the server's permission catalogue only, never from request
// input and never by a module (ADR-0009 PS-12; a fitness test greps for other callers). Declaring
// the same class again is a no-op; declaring a different one is refused, so a class cannot be edited.
func RegisterScopeClass(p Permission, c ScopeClass) error {
	if p == "" || !c.Valid() {
		return fmt.Errorf("%w: %q as %s", ErrScopeClass, p, c)
	}
	scopeClasses.Lock()
	defer scopeClasses.Unlock()
	if old, ok := scopeClasses.m[p]; ok && old != c {
		return fmt.Errorf("%w: %q is already %s, not %s", ErrScopeClass, p, old, c)
	}
	scopeClasses.m[p] = c
	return nil
}

// ScopeClassOf returns the registered class of p. An unregistered permission is platform, so a typo
// or a late registration denies rather than grants (fail closed).
func ScopeClassOf(p Permission) ScopeClass {
	scopeClasses.RLock()
	defer scopeClasses.RUnlock()
	if c, ok := scopeClasses.m[p]; ok {
		return c
	}
	return ScopePlatform
}

// IsPlatformOnly reports whether p is exercised at platform scope only. It reads the registered set;
// an unregistered permission is platform-only.
func IsPlatformOnly(p Permission) bool { return ScopeClassOf(p) == ScopePlatform }

// ScopeClasses returns a copy of the registered declarations, for the drift guard and the generated
// allow-list.
func ScopeClasses() map[Permission]ScopeClass {
	scopeClasses.RLock()
	defer scopeClasses.RUnlock()
	out := make(map[Permission]ScopeClass, len(scopeClasses.m))
	for p, c := range scopeClasses.m {
		out[p] = c
	}
	return out
}
