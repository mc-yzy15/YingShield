package modtrust_test

import (
	"errors"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

func TestUnwiredTrustFailsClosed(t *testing.T) {
	verifier, err := modtrust.NewVerifier(modtrust.Anchor{})
	if err != nil || verifier.Status() != modtrust.Unwired {
		t.Fatalf("expected explicitly unwired verifier, got %v, %v", verifier, err)
	}
	_, err = verifier.VerifyPolicy(modtrust.SignedPolicy{}, nil, modtrust.Clock{})
	if !errors.Is(err, modtrust.SignerUntrusted) {
		t.Fatalf("unwired verifier accepted policy or returned wrong rejection: %v", err)
	}
	_, err = modtrust.NewVerifier(modtrust.Anchor{Domain: "partial"})
	if !errors.Is(err, modtrust.SignerUntrusted) {
		t.Fatalf("partial anchor accepted or returned wrong rejection: %v", err)
	}
}
