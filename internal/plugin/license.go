package plugin

// Community Edition limits. Community gives results, commercial
// gives control: one zone with up to ten hostnames, preset
// protection levels only, no fine-grained settings.
const (
	CommunityMaxZones     = 1
	CommunityMaxHostnames = 10
)

// License is the entitlement a build runs under. Community Edition
// uses CommunityLicense; commercial builds supply their own
// implementation from the private repository (license-key checking
// lives there, never in this repository).
type License interface {
	// Valid reports whether the license currently entitles the
	// build to run at its edition's limits.
	Valid() bool
	// Edition returns the edition this license belongs to.
	Edition() Edition
	// Zones returns the maximum number of zones allowed.
	Zones() int
}

// CommunityLicense is the Community Edition entitlement. It needs
// no key and never expires: the AGPL-3.0 edition is free to run
// within its limits. The limits are a conversion guide, not a
// hard lock — the code is open, and commercial value lives in
// the commercial modules and support, not in these numbers.
type CommunityLicense struct{}

// Valid always reports true: Community Edition requires no license key.
func (CommunityLicense) Valid() bool { return true }

// Edition returns EditionCommunity.
func (CommunityLicense) Edition() Edition { return EditionCommunity }

// Zones returns the Community Edition zone limit: exactly one zone.
func (CommunityLicense) Zones() int { return CommunityMaxZones }

// Hostnames returns the Community Edition hostname limit within
// the single zone.
func (CommunityLicense) Hostnames() int { return CommunityMaxHostnames }

// PresetsOnly reports that Community Edition exposes only coarse
// preset protection levels (core.ProtectionLevel), never
// fine-grained settings. Fine-grained adjustment of every setting
// is a commercial feature.
func (CommunityLicense) PresetsOnly() bool { return true }

// FineGrainedSettings reports whether per-setting tuning is
// available. It is not, in Community Edition.
func (CommunityLicense) FineGrainedSettings() bool { return false }

// Compile-time check that CommunityLicense satisfies License.
var _ License = CommunityLicense{}
