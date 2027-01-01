package modtrust

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/mc-yzy15/YingShield/internal/modwire"
)

const (
	revocationDomain   = "YingShield/revocation-bundle/v1\x00"
	RevocationValidity = 180 * 24 * time.Hour
	MaxRevokedCerts    = 4096
	MaxRevocationFile  = 2 << 20
)

type RevocationBundle struct {
	SchemaVersion int              `json:"schema_version"`
	Domain        string           `json:"domain"`
	Epoch         uint64           `json:"epoch"`
	IssuedAt      time.Time        `json:"issued_at"`
	ExpiresAt     time.Time        `json:"expires_at"`
	Revoked       []CertificateRef `json:"revoked"`
}

type revocationEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func parseRevocation(payload []byte) (RevocationBundle, error) {
	var bundle RevocationBundle
	if len(payload) > MaxRevocationFile || !modwire.Decode(payload, &bundle) || bundle.SchemaVersion != 1 ||
		!identifier.MatchString(bundle.Domain) || !validSequence(bundle.Epoch) || bundle.IssuedAt.IsZero() ||
		!ValidRevokedCertificates(bundle.Revoked) {
		return RevocationBundle{}, reject(ContentMismatch, "invalid revocation bundle")
	}
	if !bundle.ExpiresAt.Equal(bundle.IssuedAt.Add(RevocationValidity)) {
		return RevocationBundle{}, reject(TrustStale, "revocation validity must be exactly 180 days")
	}
	return bundle, nil
}

func ValidRevokedCertificates(refs []CertificateRef) bool {
	if len(refs) == 0 || len(refs) > MaxRevokedCerts {
		return false
	}
	_, valid := indexValues(refs, CertificateRef.valid)
	return valid
}

func (verifier *Verifier) SignRevocation(payload []byte, key *mldsa.PrivateKey, clock Clock) ([]byte, error) {
	if verifier.Status() != Wired || key == nil || !key.PublicKey().Equal(verifier.root.PublicKey) {
		return nil, reject(SignerUntrusted, "revocation key does not match the pinned root")
	}
	if err := verifier.checkClock(clock); err != nil {
		return nil, err
	}
	if _, err := verifier.checkRevocation(payload, 0, clock); err != nil {
		return nil, err
	}
	signature, err := key.Sign(nil, signedBytes(revocationDomain, payload), nil)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(revocationEnvelope{base64.StdEncoding.EncodeToString(payload), base64.StdEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, err
	}
	if len(encoded) > MaxRevocationFile {
		return nil, reject(PackageLimitExceeded, "revocation envelope exceeds its size limit")
	}
	return encoded, nil
}

func (verifier *Verifier) VerifyRevocation(data []byte, epoch uint64, clock Clock) (RevocationBundle, error) {
	if err := verifier.checkClock(clock); err != nil {
		return RevocationBundle{}, err
	}
	var wire revocationEnvelope
	if len(data) > MaxRevocationFile || !modwire.Decode(data, &wire) {
		return RevocationBundle{}, reject(ContentMismatch, "invalid signed revocation envelope")
	}
	payload, payloadErr := base64.StdEncoding.Strict().DecodeString(wire.Payload)
	signature, sigErr := base64.StdEncoding.Strict().DecodeString(wire.Signature)
	if payloadErr != nil || sigErr != nil || len(signature) != mldsa.MLDSA87SignatureSize ||
		mldsa.Verify(verifier.root.PublicKey.(*mldsa.PublicKey), signedBytes(revocationDomain, payload), signature, nil) != nil {
		return RevocationBundle{}, reject(SignatureInvalid, "revocation signature verification failed")
	}
	return verifier.checkRevocation(payload, epoch, clock)
}

func (verifier *Verifier) checkRevocation(payload []byte, epoch uint64, clock Clock) (RevocationBundle, error) {
	bundle, err := parseRevocation(payload)
	if err != nil {
		return RevocationBundle{}, err
	}
	if bundle.Domain != verifier.anchor.Domain {
		return RevocationBundle{}, reject(SignerUntrusted, "revocation domain mismatch")
	}
	root := Reference(verifier.root, verifier.root)
	for _, ref := range bundle.Revoked {
		if ref.Identity == root.Identity || ref.DER == root.DER {
			return RevocationBundle{}, reject(SignerUntrusted, "the trust anchor must be replaced by a binary update")
		}
	}
	if bundle.Epoch <= epoch {
		return RevocationBundle{}, reject(DowngradeDenied, "revocation epoch did not advance")
	}
	if bundle.IssuedAt.Before(verifier.root.NotBefore) || clock.Now.Before(bundle.IssuedAt) {
		return RevocationBundle{}, reject(ClockUntrusted, "revocation issuance time is outside the trusted interval")
	}
	if !clock.Now.Before(bundle.ExpiresAt) || clock.Now.After(verifier.root.NotAfter) {
		return RevocationBundle{}, reject(TrustStale, "revocation bundle or root certificate has expired")
	}
	return bundle, nil
}

func (verifier *Verifier) WithRevocations(refs []CertificateRef) *Verifier {
	if len(refs) == 0 {
		return verifier
	}
	copy := *verifier
	copy.revoked = revocationIndex{certs: make(map[Identity]bool), files: make(map[Digest]bool)}
	for _, ref := range refs {
		copy.revoked.certs[ref.Identity] = true
		copy.revoked.files[ref.DER] = true
	}
	return &copy
}

func (verifier *Verifier) CertificateRevoked(ref CertificateRef) bool {
	return verifier.revoked.certs[ref.Identity] || verifier.revoked.files[ref.DER]
}
