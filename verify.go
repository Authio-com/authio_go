package authio

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/mldsa"
)

// Signature algorithms Authio issues.
const (
	// AlgEdDSA signs user sessions, and M2M tokens by default.
	AlgEdDSA = "EdDSA"
	// AlgMLDSA65 is post-quantum (FIPS 204, RFC 9964). M2M clients opt in.
	AlgMLDSA65 = "ML-DSA-65"
)

const (
	defaultIssuer   = "https://identity.authio.com"
	defaultAudience = "authio"

	maxTokenBytes = 64 << 10
	maxJWKSBytes  = 1 << 20
	jwksTTL       = 10 * time.Minute
	jwksCooldown  = 30 * time.Second
	jwksRetry     = 2 * time.Second
	jwksTimeout   = 5 * time.Second
	clockLeeway   = 5 * time.Second
)

// ErrInvalidToken is wrapped by every error that means the token itself was
// refused. Any other error from Verify means the check could not be made, for
// example because the signing keys could not be fetched.
var ErrInvalidToken = errors.New("authio: invalid token")

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidToken, reason) }

// VerifierConfig configures a Verifier. Only ProjectID is required.
type VerifierConfig struct {
	// ProjectID is your Authio project. All projects share signing keys, so
	// this is what stops a token from someone else's project being accepted.
	ProjectID string
	// Algorithms limits which signatures are accepted. Empty accepts both
	// AlgEdDSA and AlgMLDSA65. Set it to AlgMLDSA65 alone on a service that
	// should only see post-quantum tokens.
	Algorithms []string
	// Issuer defaults to https://identity.authio.com.
	Issuer string
	// Audience defaults to "authio".
	Audience string
	// AuthURL is where signing keys are fetched from. Defaults to Issuer.
	AuthURL string
	// HTTPClient defaults to http.DefaultClient.
	HTTPClient *http.Client
}

// Claims are the verified contents of an access token.
type Claims struct {
	// Subject is the user ID, or the client ID on an M2M token.
	Subject   string
	ProjectID string
	// OrgID is the active organization. Empty if none is selected.
	OrgID string
	Role  string
	// SessionID is empty on M2M tokens.
	SessionID string
	ClientID  string
	Email     string
	Scopes    []string
	// M2M is true for client-credentials tokens, which have no user.
	M2M       bool
	ExpiresAt time.Time
	// Algorithm is the signature that was verified.
	Algorithm string
	// Raw holds every claim by its exact name, including custom claims.
	Raw map[string]json.RawMessage
}

// HasScope reports whether the token was granted scope.
func (c *Claims) HasScope(scope string) bool { return slices.Contains(c.Scopes, scope) }

// Verifier checks Authio access tokens locally, caching the signing keys.
// Create one and reuse it; it is safe for concurrent use.
type Verifier struct {
	cfg     VerifierConfig
	jwksURL string
	now     func() time.Time

	mu          sync.Mutex
	keys        map[string]verifyKey
	fetchedAt   time.Time
	failedAt    time.Time
	lastFailure error
}

type verifyKey struct {
	alg   string
	ed    ed25519.PublicKey
	mldsa *mldsa.PublicKey
}

// NewVerifier returns a Verifier for one project.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.ProjectID == "" {
		return nil, errors.New("authio: ProjectID is required")
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = []string{AlgEdDSA, AlgMLDSA65}
	}
	cfg.Algorithms = slices.Clone(cfg.Algorithms)
	for _, a := range cfg.Algorithms {
		if a != AlgEdDSA && a != AlgMLDSA65 {
			return nil, fmt.Errorf("authio: unsupported algorithm %q", a)
		}
	}
	if cfg.Issuer == "" {
		cfg.Issuer = defaultIssuer
	}
	if cfg.Audience == "" {
		cfg.Audience = defaultAudience
	}
	if cfg.AuthURL == "" {
		cfg.AuthURL = cfg.Issuer
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	return &Verifier{
		cfg:     cfg,
		jwksURL: strings.TrimRight(cfg.AuthURL, "/") + "/v1/auth/.well-known/jwks.json?alg=all",
		now:     time.Now,
	}, nil
}

// Verify checks the signature, issuer, audience, expiry and project of an
// access token (without the "Bearer " prefix) and returns its claims. It does
// not contact Authio per token, so a revoked session is accepted until its
// token expires.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	if len(token) > maxTokenBytes {
		return nil, invalid("too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("malformed")
	}
	header, err := decodeObject(parts[0])
	if err != nil {
		return nil, invalid("malformed header")
	}
	alg, kid := str(header, "alg"), str(header, "kid")
	if !slices.Contains(v.cfg.Algorithms, alg) {
		return nil, invalid("signature algorithm not accepted")
	}
	if _, ok := header["crit"]; ok {
		return nil, invalid("unsupported critical header")
	}
	if kid == "" {
		return nil, invalid("no key ID")
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, invalid("malformed signature")
	}
	key, err := v.key(ctx, kid)
	if err != nil {
		return nil, err
	}
	// The key decides the algorithm; the header only has to agree with it.
	if key.alg != alg {
		return nil, invalid("key does not match signature algorithm")
	}
	signed := []byte(parts[0] + "." + parts[1])
	switch key.alg {
	case AlgEdDSA:
		if !ed25519.Verify(key.ed, signed, sig) {
			return nil, invalid("bad signature")
		}
	case AlgMLDSA65:
		if mldsa.Verify(key.mldsa, signed, sig, nil) != nil {
			return nil, invalid("bad signature")
		}
	default:
		return nil, invalid("signature algorithm not accepted")
	}

	raw, err := decodeObject(parts[1])
	if err != nil {
		return nil, invalid("malformed claims")
	}
	return v.checkClaims(raw, alg)
}

func (v *Verifier) checkClaims(raw map[string]json.RawMessage, alg string) (*Claims, error) {
	if str(raw, "iss") != v.cfg.Issuer {
		return nil, invalid("wrong issuer")
	}
	if !slices.Contains(strs(raw, "aud"), v.cfg.Audience) {
		return nil, invalid("wrong audience")
	}
	now := v.now()
	exp, ok := unixTime(raw, "exp")
	if !ok {
		return nil, invalid("no expiry")
	}
	if !now.Before(exp.Add(clockLeeway)) {
		return nil, invalid("expired")
	}
	if _, present := raw["nbf"]; present {
		if nbf, ok := unixTime(raw, "nbf"); !ok || now.Add(clockLeeway).Before(nbf) {
			return nil, invalid("not valid yet")
		}
	}
	// Authio signs widget and passkey-recovery tokens with the same keys.
	// Those must not work as a sign-in.
	use := str(raw, "token_use")
	if use != "session" && use != "m2m" {
		return nil, invalid("not an access token")
	}
	if str(raw, "project_id") != v.cfg.ProjectID {
		return nil, invalid("issued for a different project")
	}
	sub := str(raw, "sub")
	if sub == "" {
		return nil, invalid("no subject")
	}
	scopes := strs(raw, "scopes")
	if len(scopes) == 0 {
		scopes = strings.Fields(str(raw, "scope"))
	}
	return &Claims{
		Subject:   sub,
		ProjectID: v.cfg.ProjectID,
		OrgID:     str(raw, "act_org"),
		Role:      str(raw, "act_role"),
		SessionID: str(raw, "sid"),
		ClientID:  str(raw, "client_id"),
		Email:     str(raw, "email"),
		Scopes:    scopes,
		M2M:       use == "m2m",
		ExpiresAt: exp,
		Algorithm: alg,
		Raw:       raw,
	}, nil
}

// key returns the signing key for kid, fetching the key set when it is stale
// or does not have kid. Unknown kids refetch at most once per jwksCooldown.
func (v *Verifier) key(ctx context.Context, kid string) (verifyKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return verifyKey{}, err
	}
	now := v.now()
	k, known := v.keys[kid]
	age := now.Sub(v.fetchedAt)
	if v.keys != nil && ((known && age < jwksTTL) || (!known && age < jwksCooldown)) {
		if !known {
			return verifyKey{}, invalid("unknown signing key")
		}
		return k, nil
	}
	if v.lastFailure != nil && now.Sub(v.failedAt) < jwksRetry {
		return verifyKey{}, v.lastFailure
	}
	// Other callers wait for this fetch, so one caller giving up must not
	// cancel it.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksTimeout)
	defer cancel()
	keys, err := v.fetchKeys(fctx)
	if err != nil {
		v.failedAt, v.lastFailure = v.now(), fmt.Errorf("authio: fetch signing keys: %w", err)
		return verifyKey{}, v.lastFailure
	}
	v.keys, v.fetchedAt, v.lastFailure = keys, v.now(), nil
	if k, known = keys[kid]; !known {
		return verifyKey{}, invalid("unknown signing key")
	}
	return k, nil
}

func (v *Verifier) fetchKeys(ctx context.Context) (map[string]verifyKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "authio-go/"+Version)
	req.Header.Set("X-Authio-SDK", "go/"+Version)
	req.Header.Set("X-Authio-Project", v.cfg.ProjectID)
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct{ Kty, Crv, Alg, Kid, X, Pub string } `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return nil, err
	}
	keys := make(map[string]verifyKey, len(set.Keys))
	for _, j := range set.Keys {
		// A key this version does not understand is skipped, so adding one
		// cannot break tokens signed by the others.
		switch {
		case j.Kid == "":
		case j.Kty == "OKP" && j.Crv == "Ed25519":
			if b, err := decodeSegment(j.X); err == nil && len(b) == ed25519.PublicKeySize {
				keys[j.Kid] = verifyKey{alg: AlgEdDSA, ed: ed25519.PublicKey(b)}
			}
		case j.Kty == "AKP" && j.Alg == AlgMLDSA65:
			if b, err := decodeSegment(j.Pub); err == nil {
				if pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b); err == nil {
					keys[j.Kid] = verifyKey{alg: AlgMLDSA65, mldsa: pub}
				}
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys")
	}
	return keys, nil
}

func decodeSegment(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") { // encoding/base64 skips these
		return nil, errors.New("invalid base64url")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// decodeObject decodes into a map, not a struct: struct decoding matches
// field names case-insensitively, and a custom claim named "SUB" must never be
// read as "sub".
func decodeObject(seg string) (map[string]json.RawMessage, error) {
	b, err := decodeSegment(seg)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not an object")
	}
	return m, nil
}

func str(m map[string]json.RawMessage, name string) string {
	var s string
	if json.Unmarshal(m[name], &s) != nil {
		return ""
	}
	return s
}

// strs reads a claim that is a string or a list of strings.
func strs(m map[string]json.RawMessage, name string) []string {
	if bytes.HasPrefix(bytes.TrimSpace(m[name]), []byte(`"`)) {
		return []string{str(m, name)}
	}
	var l []string
	if json.Unmarshal(m[name], &l) != nil {
		return nil
	}
	return l
}

func unixTime(m map[string]json.RawMessage, name string) (time.Time, bool) {
	var f *float64
	if json.Unmarshal(m[name], &f) != nil || f == nil || *f < 0 || *f > math.MaxInt32*100 {
		return time.Time{}, false
	}
	return time.Unix(int64(*f), 0), true
}
