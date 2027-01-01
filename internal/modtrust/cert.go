// Package modtrust verifies YingShield module trust without network or system CA access.
package modtrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"time"
)

const (
	MaxCertificate = 16 << 10
	MaxSequence    = 1<<53 - 1
)

type Digest string

func Sum(data []byte) Digest {
	digest := sha256.Sum256(data)
	return Digest(hex.EncodeToString(digest[:]))
}

func (digest Digest) Valid() bool { return len(digest) == sha256.Size*2 && lowerHex(string(digest)) }

type Identity struct {
	IssuerSPKI Digest `json:"issuer_spki_sha256"`
	Serial     string `json:"serial"`
}

func (id Identity) valid() bool {
	return id.IssuerSPKI.Valid() && len(id.Serial) > 0 && len(id.Serial) <= 40 && id.Serial[0] != '0' && lowerHex(id.Serial)
}

func lowerHex(value string) bool {
	for _, char := range value {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

type CertificateRef struct {
	Identity Identity `json:"identity"`
	DER      Digest   `json:"der_sha256"`
}

func (ref CertificateRef) valid() bool { return ref.Identity.valid() && ref.DER.Valid() }

// Reference constructs an authorization identity. It does not validate a signature or chain.
func Reference(cert, issuer *x509.Certificate) CertificateRef {
	return CertificateRef{
		Identity: Identity{IssuerSPKI: Sum(issuer.RawSubjectPublicKeyInfo), Serial: cert.SerialNumber.Text(16)},
		DER:      Sum(cert.Raw),
	}
}

type Role string

const (
	PublisherRole Role = "publisher"
	PolicyRole    Role = "policy"
)

type IntermediateAuthorization struct {
	Certificate CertificateRef `json:"certificate"`
	Role        Role           `json:"role"`
}

// Anchor is injected only by trusted build/host code, never by a module or a policy.
type Anchor struct {
	RootDER               []byte
	RootSPKI              Digest
	Domain                string
	PolicySigningEKU      asn1.ObjectIdentifier
	Intermediates         []IntermediateAuthorization
	PolicySigners         []CertificateRef
	MinimumPolicySequence uint64
}

type Status string

const (
	Unwired Status = "unwired"
	Wired   Status = "wired"
)

type Verifier struct {
	root       *x509.Certificate
	roots      *x509.CertPool
	anchor     Anchor
	generation Digest
	bootstrap  delegations
	revoked    revocationIndex
}

func (verifier *Verifier) TrustAnchorStatus() (Digest, []IntermediateAuthorization) {
	if verifier.Status() != Wired {
		return "", nil
	}
	return verifier.anchor.RootSPKI, slices.Clone(verifier.anchor.Intermediates)
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,63}$`)

// NewVerifier leaves the zero anchor explicitly unwired. Partial anchors are errors.
func NewVerifier(anchor Anchor) (*Verifier, error) {
	if len(anchor.RootDER) == 0 && anchor.RootSPKI == "" && anchor.Domain == "" && len(anchor.PolicySigningEKU) == 0 &&
		len(anchor.Intermediates) == 0 && len(anchor.PolicySigners) == 0 && anchor.MinimumPolicySequence == 0 {
		return &Verifier{}, nil
	}
	if !identifier.MatchString(anchor.Domain) || !validSequence(anchor.MinimumPolicySequence) ||
		len(anchor.Intermediates) == 0 || len(anchor.PolicySigners) == 0 || !privateEKU(anchor.PolicySigningEKU) {
		return nil, reject(SignerUntrusted, "invalid trust anchor configuration")
	}
	if len(anchor.RootDER) > MaxCertificate || len(anchor.Intermediates) > maxPolicyEntries || len(anchor.PolicySigners) > maxPolicyEntries {
		return nil, reject(PackageLimitExceeded, "bootstrap authorization limit exceeded")
	}
	root, err := parseCertificate(slices.Clone(anchor.RootDER))
	if err != nil {
		return nil, err
	}
	key, ok := root.PublicKey.(*mldsa.PublicKey)
	if !ok || root.PublicKeyAlgorithm != x509.MLDSA || key.Parameters() != mldsa.MLDSA87() ||
		root.SignatureAlgorithm != x509.MLDSA87 || !caProfile(root) || root.MaxPathLenZero || anchor.RootSPKI != Sum(root.RawSubjectPublicKeyInfo) ||
		root.NotAfter.Before(root.NotBefore.AddDate(100, 0, 0)) || !bytes.Equal(root.RawSubject, root.RawIssuer) ||
		root.CheckSignatureFrom(root) != nil {
		return nil, reject(SignerUntrusted, "invalid ml-dsa-87 root certificate")
	}
	bootstrap, err := indexDelegations(anchor.Intermediates, anchor.PolicySigners, anchor.RootSPKI)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(anchor)
	if err != nil {
		return nil, reject(SignerUntrusted, "invalid trust anchor encoding")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &Verifier{
		root: root, roots: pool, generation: Sum(encoded), bootstrap: bootstrap,
		anchor: Anchor{Domain: anchor.Domain, RootSPKI: anchor.RootSPKI, PolicySigningEKU: slices.Clone(anchor.PolicySigningEKU), MinimumPolicySequence: anchor.MinimumPolicySequence, Intermediates: slices.Clone(anchor.Intermediates)},
	}, nil
}

func privateEKU(oid asn1.ObjectIdentifier) bool {
	prefix := []int{1, 3, 6, 1, 4, 1}
	if len(oid) <= len(prefix)+1 || len(oid) > 24 || !slices.Equal(oid[:len(prefix)], prefix) || oid[len(prefix)] <= 0 {
		return false
	}
	for _, arc := range oid {
		if arc < 0 || arc > 1<<31-1 {
			return false
		}
	}
	return true
}

func (verifier *Verifier) Status() Status {
	if verifier == nil || verifier.root == nil {
		return Unwired
	}
	return Wired
}

type Clock struct {
	Now        time.Time
	LowerBound time.Time
}

func (verifier *Verifier) checkClock(clock Clock) error {
	if verifier.Status() == Unwired {
		return reject(SignerUntrusted, "module trust anchor is unwired")
	}
	if clock.Now.IsZero() || clock.Now.Before(clock.LowerBound) || clock.Now.Before(verifier.root.NotBefore) || clock.Now.Year() > 9999 {
		return reject(ClockUntrusted, "clock is absent or below the trusted lower bound")
	}
	return nil
}

type Chain struct {
	LeafDER         []byte
	IntermediateDER []byte
}

type checkedChain struct {
	leaf, intermediate         CertificateRef
	leafSPKI, intermediateSPKI Digest
	key                        ed25519.PublicKey
	notBefore, notAfter        time.Time
}

func parseCertificate(der []byte) (*x509.Certificate, error) {
	if len(der) > MaxCertificate {
		return nil, reject(PackageLimitExceeded, "certificate size exceeded")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || len(cert.UnhandledCriticalExtensions) != 0 || cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 160 || !cert.NotAfter.After(cert.NotBefore) {
		return nil, reject(SignerUntrusted, "invalid certificate or unhandled critical extension")
	}
	return cert, nil
}

func caProfile(cert *x509.Certificate) bool {
	return cert.BasicConstraintsValid && cert.IsCA && cert.KeyUsage == x509.KeyUsageCertSign && len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0
}

func (verifier *Verifier) leafProfile(cert *x509.Certificate, role Role) bool {
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || cert.PublicKeyAlgorithm != x509.Ed25519 || cert.SignatureAlgorithm != x509.PureEd25519 {
		return false
	}
	switch role {
	case PublisherRole:
		return slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}) && len(cert.UnknownExtKeyUsage) == 0
	case PolicyRole:
		return len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 1 && cert.UnknownExtKeyUsage[0].Equal(verifier.anchor.PolicySigningEKU)
	default:
		return false
	}
}

func (verifier *Verifier) verifyChain(chain Chain, role Role, now time.Time) (checkedChain, error) {
	leaf, err := parseCertificate(chain.LeafDER)
	if err != nil {
		return checkedChain{}, err
	}
	intermediate, err := parseCertificate(chain.IntermediateDER)
	if err != nil {
		return checkedChain{}, err
	}
	if !verifier.leafProfile(leaf, role) || !caProfile(intermediate) || !intermediate.MaxPathLenZero || intermediate.MaxPathLen != 0 ||
		intermediate.PublicKeyAlgorithm != x509.Ed25519 || intermediate.SignatureAlgorithm != x509.MLDSA87 ||
		bytes.Equal(leaf.RawSubjectPublicKeyInfo, intermediate.RawSubjectPublicKeyInfo) ||
		!within(leaf, intermediate) || !within(intermediate, verifier.root) {
		return checkedChain{}, reject(SignerUntrusted, "certificate chain does not match the required role or shape")
	}
	leafRef, intermediateRef := Reference(leaf, intermediate), Reference(intermediate, verifier.root)
	if verifier.CertificateRevoked(leafRef) || verifier.CertificateRevoked(intermediateRef) {
		return checkedChain{}, reject(Revoked, "signing chain is revoked by the root")
	}
	for _, cert := range []*x509.Certificate{leaf, intermediate, verifier.root} {
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return checkedChain{}, reject(CertExpired, "certificate is outside its validity interval")
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(intermediate)
	// EKUs are checked explicitly above; Verify handles X.509 path and name constraints.
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: verifier.roots, Intermediates: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(paths) != 1 || len(paths[0]) != 3 || paths[0][1] != intermediate || paths[0][2] != verifier.root {
		return checkedChain{}, reject(SignerUntrusted, "certificate does not chain through the supplied intermediate to the pinned root")
	}
	key, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return checkedChain{}, reject(SignerUntrusted, "invalid leaf public key")
	}
	return checkedChain{
		leaf: leafRef, intermediate: intermediateRef, key: key,
		leafSPKI: Sum(leaf.RawSubjectPublicKeyInfo), intermediateSPKI: Sum(intermediate.RawSubjectPublicKeyInfo),
		notBefore: leaf.NotBefore, notAfter: leaf.NotAfter,
	}, nil
}

func within(child, parent *x509.Certificate) bool {
	return !child.NotBefore.Before(parent.NotBefore) && !child.NotAfter.After(parent.NotAfter)
}

func validSequence(sequence uint64) bool { return sequence > 0 && sequence <= MaxSequence }
