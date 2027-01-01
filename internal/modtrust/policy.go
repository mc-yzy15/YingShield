package modtrust

import (
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"time"

	"github.com/mc-yzy15/YingShield/internal/modwire"
)

const (
	MaxPolicyBytes   = 1 << 20
	MaxManifestBytes = 256 << 10
	maxPolicyEntries = 4096
	policyDomain     = "YingShield/module-policy/v1\x00"
	manifestDomain   = "YingShield/module-manifest/v1\x00"
)

type Scope struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Edition string `json:"edition"`
}

func (scope Scope) valid() bool {
	return identifier.MatchString(scope.Name) && (scope.Edition == "community" || scope.Edition == "commercial") &&
		(scope.Kind == "rules" || scope.Kind == "model" || scope.Kind == "decoy" || scope.Kind == "panel-schema")
}

type PublisherAuthorization struct {
	Certificate CertificateRef `json:"certificate"`
	Scope       Scope          `json:"scope"`
}

type Release struct {
	Sequence uint64   `json:"release_sequence"`
	Manifest Digest   `json:"manifest_sha256"`
	Signer   Identity `json:"publisher"`
}

type Catalog struct {
	Name     string    `json:"name"`
	Head     uint64    `json:"head"`
	Minimum  uint64    `json:"minimum"`
	Loadable []Release `json:"loadable"`
}

type Revocations struct {
	Certificates []Identity `json:"certificates"`
	Keys         []Digest   `json:"spki_sha256"`
	Artifacts    []Digest   `json:"manifest_sha256"`
}

type Policy struct {
	Domain             string                      `json:"domain"`
	Sequence           uint64                      `json:"sequence"`
	IssuedAt           time.Time                   `json:"issued_at"`
	ExpiresAt          time.Time                   `json:"expires_at"`
	PolicyIntermediate CertificateRef              `json:"policy_intermediate"`
	Intermediates      []IntermediateAuthorization `json:"intermediates"`
	PolicySigners      []CertificateRef            `json:"policy_signers"`
	Publishers         []PublisherAuthorization    `json:"publishers"`
	Catalog            []Catalog                   `json:"catalog"`
	Revoked            Revocations                 `json:"revoked"`
}

type SignedPolicy struct {
	Payload   []byte
	Signature []byte
	Chain     Chain
}

type delegations struct {
	intermediates map[Identity]IntermediateAuthorization
	policySigners map[Identity]CertificateRef
}

func indexDelegations(intermediates []IntermediateAuthorization, policySigners []CertificateRef, root Digest) (delegations, error) {
	index := delegations{make(map[Identity]IntermediateAuthorization), make(map[Identity]CertificateRef)}
	for _, entry := range intermediates {
		id := entry.Certificate.Identity
		if !entry.Certificate.valid() || id.IssuerSPKI != root || (entry.Role != PublisherRole && entry.Role != PolicyRole) || index.intermediates[id].Role != "" {
			return delegations{}, reject(SignerUntrusted, "invalid or duplicate intermediate delegation")
		}
		index.intermediates[id] = entry
	}
	for _, entry := range policySigners {
		id := entry.Identity
		if !entry.valid() || id.IssuerSPKI == root || index.policySigners[id] != (CertificateRef{}) {
			return delegations{}, reject(SignerUntrusted, "invalid or duplicate policy signer delegation")
		}
		index.policySigners[id] = entry
	}
	return index, nil
}

func (index delegations) allows(cert CertificateRef, role Role) bool {
	return index.intermediates[cert.Identity] == (IntermediateAuthorization{Certificate: cert, Role: role})
}

type revocationIndex struct {
	certs map[Identity]bool
	keys  map[Digest]bool
	files map[Digest]bool
}

func indexValues[Value comparable](values []Value, valid func(Value) bool) (map[Value]bool, bool) {
	index := make(map[Value]bool, len(values))
	for _, value := range values {
		if !valid(value) || index[value] {
			return nil, false
		}
		index[value] = true
	}
	return index, true
}

func retains[Value comparable](current, previous map[Value]bool) bool {
	for value := range previous {
		if !current[value] {
			return false
		}
	}
	return true
}

func (index revocationIndex) blocks(chain checkedChain, root Digest) bool {
	return index.certs[chain.leaf.Identity] || index.certs[chain.intermediate.Identity] ||
		index.keys[chain.leafSPKI] || index.keys[chain.intermediateSPKI] || index.keys[root]
}

type publisherScope struct {
	identity Identity
	scope    Scope
}

type moduleReleases struct {
	head, minimum uint64
	loadable      map[uint64]Release
}

// Snapshot is an immutable verified policy. The host must retain the latest accepted snapshot.
type Snapshot struct {
	generation, digest Digest
	sequence           uint64
	issued, expires    time.Time
	signer             checkedChain
	delegations        delegations
	revoked            revocationIndex
	publishers         map[publisherScope]CertificateRef
	catalog            map[string]moduleReleases
	boundaries         map[string]moduleReleases
}

func (snapshot *Snapshot) Sequence() uint64    { return snapshot.sequence }
func (snapshot *Snapshot) Digest() Digest      { return snapshot.digest }
func (snapshot *Snapshot) IssuedAt() time.Time { return snapshot.issued }

func signedBytes(domain string, payload []byte) []byte {
	return append([]byte(domain), payload...)
}

func sign(key ed25519.PrivateKey, domain string, payload []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, reject(SignerUntrusted, "invalid signing key")
	}
	return ed25519.Sign(key, signedBytes(domain, payload)), nil
}

func signatureSize(signature []byte) error {
	if len(signature) == 0 {
		return reject(SignatureMissing, "missing detached signature")
	}
	if len(signature) != ed25519.SignatureSize {
		return reject(SignatureInvalid, "invalid detached signature size")
	}
	return nil
}

func SignPolicy(policy Policy, key ed25519.PrivateKey) (payload, signature []byte, err error) {
	policy.IssuedAt, policy.ExpiresAt = policy.IssuedAt.UTC(), policy.ExpiresAt.UTC()
	policy.Intermediates = nonNil(policy.Intermediates)
	policy.PolicySigners = nonNil(policy.PolicySigners)
	policy.Publishers = nonNil(policy.Publishers)
	policy.Catalog = nonNil(policy.Catalog)
	policy.Revoked.Certificates = nonNil(policy.Revoked.Certificates)
	policy.Revoked.Keys = nonNil(policy.Revoked.Keys)
	policy.Revoked.Artifacts = nonNil(policy.Revoked.Artifacts)
	payload, err = json.Marshal(policy)
	if err != nil {
		return nil, nil, reject(ContentMismatch, "invalid policy encoding")
	}
	if len(payload) > MaxPolicyBytes {
		return nil, nil, reject(PackageLimitExceeded, "policy size exceeded")
	}
	signature, err = sign(key, policyDomain, payload)
	return payload, signature, err
}

func nonNil[Value any](values []Value) []Value {
	if values == nil {
		return []Value{}
	}
	return values
}

// VerifyPolicy authorizes a successor against current, never against its own new delegations.
// Pass nil only at bootstrap; the host must serialize acceptance and preserve its high-water state.
func (verifier *Verifier) VerifyPolicy(signed SignedPolicy, current *Snapshot, clock Clock) (*Snapshot, error) {
	if err := verifier.checkClock(clock); err != nil {
		return nil, err
	}
	if err := signatureSize(signed.Signature); err != nil {
		return nil, err
	}
	if len(signed.Payload) > MaxPolicyBytes {
		return nil, reject(PackageLimitExceeded, "policy size exceeded")
	}
	authority := verifier.bootstrap
	if current != nil {
		if current.generation != verifier.generation {
			return nil, reject(SignerUntrusted, "policy is from a different trust generation")
		}
		if clock.Now.Before(current.issued) {
			return nil, reject(ClockUntrusted, "clock is below the accepted policy time")
		}
		authority = current.delegations
	}
	chain, err := verifier.verifyChain(signed.Chain, PolicyRole, clock.Now)
	if err != nil {
		return nil, err
	}
	if current != nil && current.revoked.blocks(chain, verifier.anchor.RootSPKI) {
		return nil, reject(Revoked, "policy signing chain is revoked")
	}
	if current != nil && (verifier.CertificateRevoked(current.signer.leaf) || verifier.CertificateRevoked(current.signer.intermediate)) &&
		(!verifier.bootstrap.allows(chain.intermediate, PolicyRole) || verifier.bootstrap.policySigners[chain.leaf.Identity] != chain.leaf) {
		return nil, reject(Revoked, "revoked policy cannot be the sole authority for a successor signer")
	}
	if !authority.allows(chain.intermediate, PolicyRole) || authority.policySigners[chain.leaf.Identity] != chain.leaf {
		return nil, reject(SignerUntrusted, "policy signing chain is not delegated")
	}
	if !ed25519.Verify(chain.key, signedBytes(policyDomain, signed.Payload), signed.Signature) {
		return nil, reject(SignatureInvalid, "policy signature verification failed")
	}
	return verifier.validatePolicy(signed.Payload, chain, current, clock)
}

func (verifier *Verifier) SignPolicyDocument(payload []byte, key ed25519.PrivateKey, chain Chain, clock Clock) (SignedPolicy, error) {
	if err := verifier.checkClock(clock); err != nil {
		return SignedPolicy{}, err
	}
	checked, err := verifier.verifyChain(chain, PolicyRole, clock.Now)
	if err != nil {
		return SignedPolicy{}, err
	}
	if len(key) != ed25519.PrivateKeySize || !checked.key.Equal(key.Public()) || !verifier.bootstrap.allows(checked.intermediate, PolicyRole) {
		return SignedPolicy{}, reject(SignerUntrusted, "policy key or intermediate does not match the signing chain")
	}
	if len(payload) > MaxPolicyBytes {
		return SignedPolicy{}, reject(PackageLimitExceeded, "policy size exceeded")
	}
	if _, err := verifier.validatePolicy(payload, checked, nil, clock); err != nil {
		return SignedPolicy{}, err
	}
	signature, err := sign(key, policyDomain, payload)
	return SignedPolicy{Payload: payload, Signature: signature, Chain: chain}, err
}

func (verifier *Verifier) validatePolicy(payload []byte, chain checkedChain, current *Snapshot, clock Clock) (*Snapshot, error) {
	var policy Policy
	if !modwire.Decode(payload, &policy) || !validSequence(policy.Sequence) {
		return nil, reject(ContentMismatch, "invalid policy document")
	}
	if policy.Domain != verifier.anchor.Domain || policy.PolicyIntermediate != chain.intermediate {
		return nil, reject(SignerUntrusted, "policy domain or intermediate binding mismatch")
	}
	if policy.Sequence < verifier.anchor.MinimumPolicySequence || (current != nil && policy.Sequence <= current.sequence) {
		return nil, reject(DowngradeDenied, "policy sequence did not advance")
	}
	if policy.IssuedAt.Before(chain.notBefore) || policy.IssuedAt.After(clock.Now) || (current != nil && policy.IssuedAt.Before(current.issued)) {
		return nil, reject(ClockUntrusted, "policy issuance time is outside the trusted interval")
	}
	if !clock.Now.Before(policy.ExpiresAt) || !policy.ExpiresAt.After(policy.IssuedAt) || policy.ExpiresAt.Sub(policy.IssuedAt) > 30*24*time.Hour {
		return nil, reject(TrustStale, "policy validity interval is invalid or expired")
	}
	return verifier.indexPolicy(policy, Sum(payload), chain, current)
}

func (verifier *Verifier) indexPolicy(policy Policy, digest Digest, chain checkedChain, current *Snapshot) (*Snapshot, error) {
	for _, count := range []int{len(policy.Intermediates), len(policy.PolicySigners), len(policy.Publishers), len(policy.Catalog),
		len(policy.Revoked.Certificates), len(policy.Revoked.Keys), len(policy.Revoked.Artifacts)} {
		if count > maxPolicyEntries {
			return nil, reject(PackageLimitExceeded, "policy entry limit exceeded")
		}
	}
	delegated, err := indexDelegations(policy.Intermediates, policy.PolicySigners, verifier.anchor.RootSPKI)
	if err != nil {
		return nil, err
	}
	for id, entry := range delegated.intermediates {
		initial := verifier.bootstrap.intermediates[id]
		if entry.Role == PolicyRole && initial != entry || initial.Role != "" && initial != entry ||
			current != nil && current.delegations.intermediates[id].Role != "" && current.delegations.intermediates[id] != entry {
			return nil, reject(SignerUntrusted, "intermediate role or identity was reassigned")
		}
	}
	certs, certsOK := indexValues(policy.Revoked.Certificates, Identity.valid)
	keys, keysOK := indexValues(policy.Revoked.Keys, Digest.Valid)
	files, filesOK := indexValues(policy.Revoked.Artifacts, Digest.Valid)
	if !certsOK || !keysOK || !filesOK {
		return nil, reject(ContentMismatch, "invalid or duplicate revocation")
	}
	revoked := revocationIndex{certs, keys, files}
	if revoked.blocks(chain, verifier.anchor.RootSPKI) {
		return nil, reject(Revoked, "policy revokes its own signing chain")
	}
	if current != nil && (!retains(certs, current.revoked.certs) || !retains(keys, current.revoked.keys) || !retains(files, current.revoked.files)) {
		return nil, reject(DowngradeDenied, "policy removed existing revocations")
	}
	publishers := make(map[publisherScope]CertificateRef)
	for _, publisher := range policy.Publishers {
		key := publisherScope{publisher.Certificate.Identity, publisher.Scope}
		if !publisher.Certificate.valid() || !publisher.Scope.valid() || publishers[key] != (CertificateRef{}) {
			return nil, reject(ContentMismatch, "invalid or duplicate publisher authorization")
		}
		publishers[key] = publisher.Certificate
	}
	catalog := make(map[string]moduleReleases)
	for _, module := range policy.Catalog {
		if !identifier.MatchString(module.Name) || !validSequence(module.Minimum) || !validSequence(module.Head) || module.Head < module.Minimum || catalog[module.Name].head != 0 {
			return nil, reject(ContentMismatch, "invalid or duplicate release catalog")
		}
		if len(module.Loadable) > maxPolicyEntries {
			return nil, reject(PackageLimitExceeded, "release entry limit exceeded")
		}
		loadable := make(map[uint64]Release)
		for _, release := range module.Loadable {
			if release.Sequence < module.Minimum || release.Sequence > module.Head || !release.Manifest.Valid() || !release.Signer.valid() || loadable[release.Sequence].Sequence != 0 {
				return nil, reject(ContentMismatch, "invalid or duplicate release approval")
			}
			loadable[release.Sequence] = release
		}
		if loadable[module.Head].Sequence == 0 {
			return nil, reject(ContentMismatch, "release head is not approved for loading")
		}
		catalog[module.Name] = moduleReleases{module.Head, module.Minimum, loadable}
	}
	boundaries := maps.Clone(catalog)
	if current != nil {
		for name, previous := range current.boundaries {
			if next, exists := catalog[name]; exists {
				if next.minimum < previous.minimum || next.head < previous.head {
					return nil, reject(DowngradeDenied, "policy lowered a release boundary")
				}
				for sequence, release := range next.loadable {
					if sequence <= previous.head && previous.loadable[sequence] != release {
						return nil, reject(DowngradeDenied, "policy rebound or reintroduced a release")
					}
				}
			} else {
				boundaries[name] = moduleReleases{head: previous.head, minimum: previous.minimum}
			}
		}
	}
	if len(boundaries) > maxPolicyEntries {
		return nil, reject(PackageLimitExceeded, "historical module limit exceeded")
	}
	return &Snapshot{verifier.generation, digest, policy.Sequence, policy.IssuedAt, policy.ExpiresAt, chain, delegated, revoked, publishers, catalog, boundaries}, nil
}

// SignedManifest holds verified publisher identity and the digest of the original JSON.
type SignedManifest struct {
	generation Digest
	chain      checkedChain
	digest     Digest
}

func (signed *SignedManifest) PublisherNotAfter() time.Time { return signed.chain.notAfter }

func (signed *SignedManifest) Certificates() [2]CertificateRef {
	return [2]CertificateRef{signed.chain.leaf, signed.chain.intermediate}
}

func SignManifest(payload []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(payload) > MaxManifestBytes {
		return nil, reject(PackageLimitExceeded, "manifest size exceeded")
	}
	return sign(key, manifestDomain, payload)
}

func (verifier *Verifier) VerifyManifest(payload, signature []byte, chain Chain, clock Clock) (*SignedManifest, error) {
	if err := verifier.checkClock(clock); err != nil {
		return nil, err
	}
	if err := signatureSize(signature); err != nil {
		return nil, err
	}
	if len(payload) > MaxManifestBytes {
		return nil, reject(PackageLimitExceeded, "manifest size exceeded")
	}
	checked, err := verifier.verifyChain(chain, PublisherRole, clock.Now)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(checked.key, signedBytes(manifestDomain, payload), signature) {
		return nil, reject(SignatureInvalid, "manifest signature verification failed")
	}
	return &SignedManifest{verifier.generation, checked, Sum(payload)}, nil
}

type Operation uint8

const (
	Load Operation = iota
	Install
)

func (verifier *Verifier) CheckPolicy(snapshot *Snapshot, clock Clock) error {
	if err := verifier.checkClock(clock); err != nil {
		return err
	}
	if snapshot == nil || snapshot.generation != verifier.generation {
		return reject(TrustStale, "no verified policy for this trust generation")
	}
	if verifier.CertificateRevoked(snapshot.signer.leaf) || verifier.CertificateRevoked(snapshot.signer.intermediate) {
		return reject(Revoked, "policy signing chain is revoked by the root")
	}
	if clock.Now.Before(snapshot.issued) {
		return reject(ClockUntrusted, "clock is below policy issuance time")
	}
	if !clock.Now.Before(snapshot.expires) {
		return reject(TrustStale, "policy is expired")
	}
	if clock.Now.Before(snapshot.signer.notBefore) || clock.Now.After(snapshot.signer.notAfter) {
		return reject(CertExpired, "policy certificate is outside its validity interval")
	}
	return nil
}

// Authorize checks the scope and sequence parsed by the caller from the verified manifest.
// Install additionally requires the current release head; local install history belongs to the host.
func (verifier *Verifier) Authorize(snapshot *Snapshot, signed *SignedManifest, scope Scope, sequence uint64, operation Operation, clock Clock) error {
	if err := verifier.CheckPolicy(snapshot, clock); err != nil {
		return err
	}
	if signed == nil || signed.generation != verifier.generation || (operation != Load && operation != Install) {
		return reject(SignerUntrusted, "missing verified publisher or invalid operation")
	}
	if clock.Now.Before(signed.chain.notBefore) || clock.Now.After(signed.chain.notAfter) {
		return reject(CertExpired, "publisher certificate is outside its validity interval")
	}
	if snapshot.revoked.blocks(signed.chain, verifier.anchor.RootSPKI) ||
		verifier.CertificateRevoked(signed.chain.leaf) || verifier.CertificateRevoked(signed.chain.intermediate) {
		return reject(Revoked, "publisher chain is revoked")
	}
	if snapshot.revoked.files[signed.digest] {
		return reject(Revoked, "manifest digest is revoked")
	}
	chain := signed.chain
	if chain.leafSPKI == snapshot.signer.leafSPKI || chain.leafSPKI == snapshot.signer.intermediateSPKI ||
		chain.intermediateSPKI == snapshot.signer.leafSPKI || chain.intermediateSPKI == snapshot.signer.intermediateSPKI ||
		!snapshot.delegations.allows(chain.intermediate, PublisherRole) || snapshot.publishers[publisherScope{chain.leaf.Identity, scope}] != chain.leaf {
		return reject(SignerUntrusted, "publisher is not delegated for this module scope")
	}
	module := snapshot.catalog[scope.Name]
	if !validSequence(sequence) || sequence < module.minimum || (operation == Install && module.head != 0 && sequence != module.head) {
		return reject(DowngradeDenied, "release is outside policy sequence boundaries")
	}
	if module.loadable[sequence] != (Release{Sequence: sequence, Manifest: signed.digest, Signer: chain.leaf.Identity}) {
		return reject(SignerUntrusted, "exact release is not approved")
	}
	return nil
}
