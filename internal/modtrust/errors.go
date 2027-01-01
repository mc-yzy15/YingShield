package modtrust

type Code string

const (
	SignatureMissing      Code = "SIGNATURE_MISSING"
	SignatureInvalid      Code = "SIGNATURE_INVALID"
	SignerUntrusted       Code = "SIGNER_UNTRUSTED"
	ContentMismatch       Code = "CONTENT_MISMATCH"
	CertExpired           Code = "CERT_EXPIRED"
	TrustStale            Code = "TRUST_STALE"
	ClockUntrusted        Code = "CLOCK_UNTRUSTED"
	Revoked               Code = "REVOKED"
	DowngradeDenied       Code = "DOWNGRADE_DENIED"
	Incompatible          Code = "INCOMPATIBLE"
	DependencyUnsatisfied Code = "DEPENDENCY_UNSATISFIED"
	EntitlementRequired   Code = "ENTITLEMENT_REQUIRED"
	PackageLimitExceeded  Code = "PACKAGE_LIMIT_EXCEEDED"
)

func (code Code) Error() string { return string(code) }

// Error has a stable code and a diagnostic supplied by trusted code, never by the artifact.
type Error struct {
	Code   Code
	Detail string
}

func (err *Error) Error() string { return string(err.Code) + ": " + err.Detail }
func (err *Error) Unwrap() error { return err.Code }

func reject(code Code, detail string) error { return &Error{Code: code, Detail: detail} }
