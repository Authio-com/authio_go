package authio

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mldsa"
)

type authServer struct {
	*httptest.Server
	ed      ed25519.PrivateKey
	pq      *mldsa.PrivateKey
	fetches atomic.Int32
	down    atomic.Bool
}

var b64 = base64.RawURLEncoding.EncodeToString

func newAuthServer(t *testing.T) *authServer {
	t.Helper()
	s := &authServer{}
	pub, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	s.ed, s.pq = ed, pq
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fetches.Add(1)
		if s.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.RequestURI() != "/v1/auth/.well-known/jwks.json?alg=all" {
			t.Errorf("unexpected key URL %s", r.URL.RequestURI())
		}
		if got := r.Header.Get("X-Authio-SDK"); got != "go/"+Version {
			t.Errorf("X-Authio-SDK = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "FUTURE", "kid": "later", "alg": "??"},
			{"kty": "AKP", "alg": "ML-DSA-87", "kid": "bigger", "pub": "AAAA"},
			{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "ed", "x": b64(pub)},
			{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": b64(pq.PublicKey().Bytes())},
		}})
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *authServer) verifier(t *testing.T, algs ...string) *Verifier {
	t.Helper()
	v, err := NewVerifier(VerifierConfig{ProjectID: "proj_1", AuthURL: s.URL, Algorithms: algs})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func goodClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": "https://identity.authio.com", "aud": []string{"authio"},
		"iat": now, "nbf": now, "exp": now + 300,
		"sub": "client_1", "client_id": "client_1", "project_id": "proj_1",
		"token_type": "m2m", "token_use": "m2m",
		"scopes": []string{"read", "write"}, "scope": "read write",
	}
}

func (s *authServer) sign(header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	if header["alg"] == AlgMLDSA65 {
		sig, err := s.pq.Sign(nil, []byte(in), nil)
		if err != nil {
			panic(err)
		}
		return in + "." + b64(sig)
	}
	return in + "." + b64(ed25519.Sign(s.ed, []byte(in)))
}

func hdr(alg, kid string) map[string]any { return map[string]any{"alg": alg, "kid": kid, "typ": "JWT"} }

func TestVerifyAcceptsBothAlgorithms(t *testing.T) {
	s := newAuthServer(t)
	v := s.verifier(t)
	for alg, kid := range map[string]string{AlgEdDSA: "ed", AlgMLDSA65: "pq"} {
		c, err := v.Verify(context.Background(), s.sign(hdr(alg, kid), goodClaims()))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if c.Subject != "client_1" || !c.M2M || c.Algorithm != alg || !c.HasScope("write") || c.HasScope("admin") {
			t.Fatalf("%s: claims %+v", alg, c)
		}
	}
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("fetched keys %d times, want 1", n)
	}
}

func TestVerifySessionClaims(t *testing.T) {
	s := newAuthServer(t)
	cl := goodClaims()
	delete(cl, "token_type")
	delete(cl, "client_id")
	maps.Copy(cl, map[string]any{
		"token_use": "session", "sub": "user_1", "sid": "sess_1", "act_org": "org_1", "act_role": "admin",
		"aud": "authio", "SUB": "user_2", "Project_ID": "proj_2", "plan": "pro",
	})
	c, err := s.verifier(t).Verify(context.Background(), s.sign(hdr(AlgEdDSA, "ed"), cl))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user_1" || c.SessionID != "sess_1" || c.OrgID != "org_1" || c.Role != "admin" || c.M2M || string(c.Raw["plan"]) != `"pro"` {
		t.Fatalf("claims %+v", c)
	}
}

func TestVerifyRejectsClaims(t *testing.T) {
	s := newAuthServer(t)
	v := s.verifier(t)
	now := time.Now().Unix()
	for name, change := range map[string]map[string]any{
		"expired":             {"exp": now - 60},
		"no expiry":           {"exp": nil},
		"text expiry":         {"exp": "9999999999"},
		"future":              {"nbf": now + 60},
		"issuer":              {"iss": "https://evil.example"},
		"audience":            {"aud": []string{"other"}},
		"other project":       {"project_id": "proj_2"},
		"no project":          {"project_id": nil},
		"folded project only": {"project_id": nil, "PROJECT_ID": "proj_1"},
		"widget":              {"token_use": nil, "kind": "widget"},
		"passkey recovery":    {"token_use": nil, "purpose": "passkey_reenroll"},
		"no subject":          {"sub": ""},
	} {
		cl := goodClaims()
		for k, val := range change {
			if val == nil {
				delete(cl, k)
			} else {
				cl[k] = val
			}
		}
		for alg, kid := range map[string]string{AlgEdDSA: "ed", AlgMLDSA65: "pq"} {
			if _, err := v.Verify(context.Background(), s.sign(hdr(alg, kid), cl)); !errors.Is(err, ErrInvalidToken) {
				t.Errorf("%s (%s): err = %v", name, alg, err)
			}
		}
	}
}

func TestVerifyRejectsSignatures(t *testing.T) {
	s, other := newAuthServer(t), newAuthServer(t)
	v := s.verifier(t)
	good := s.sign(hdr(AlgMLDSA65, "pq"), goodClaims())
	p := strings.Split(good, ".")
	changed := goodClaims()
	changed["sub"] = "client_2"
	cj, _ := json.Marshal(changed)
	crit := hdr(AlgEdDSA, "ed")
	crit["crit"] = []string{"x"}
	for name, tok := range map[string]string{
		"empty":            "",
		"two parts":        p[0] + "." + p[1],
		"four parts":       good + ".x",
		"no signature":     p[0] + "." + p[1] + ".",
		"changed claims":   p[0] + "." + b64(cj) + "." + p[2],
		"newline":          good[:len(good)-4] + "\n" + good[len(good)-4:],
		"wrong ML-DSA key": other.sign(hdr(AlgMLDSA65, "pq"), goodClaims()),
		"wrong EdDSA key":  other.sign(hdr(AlgEdDSA, "ed"), goodClaims()),
		"none":             s.sign(hdr("none", "ed"), goodClaims()),
		"HS256":            s.sign(hdr("HS256", "ed"), goodClaims()),
		"EdDSA on pq key":  s.sign(hdr(AlgEdDSA, "pq"), goodClaims()),
		"ML-DSA on ed key": s.sign(hdr(AlgMLDSA65, "ed"), goodClaims()),
		"unknown kid":      s.sign(hdr(AlgEdDSA, "nope"), goodClaims()),
		"no kid":           s.sign(hdr(AlgEdDSA, ""), goodClaims()),
		"crit":             s.sign(crit, goodClaims()),
		"huge":             strings.Repeat("a", maxTokenBytes+1),
	} {
		if _, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestVerifyPinnedAlgorithm(t *testing.T) {
	s := newAuthServer(t)
	v := s.verifier(t, AlgMLDSA65)
	if _, err := v.Verify(context.Background(), s.sign(hdr(AlgEdDSA, "ed"), goodClaims())); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("EdDSA accepted by an ML-DSA-only verifier: %v", err)
	}
	if _, err := v.Verify(context.Background(), s.sign(hdr(AlgMLDSA65, "pq"), goodClaims())); err != nil {
		t.Fatal(err)
	}
}

func TestKeyFetchLimits(t *testing.T) {
	s := newAuthServer(t)
	v := s.verifier(t)
	now := time.Now()
	v.now = func() time.Time { return now }
	ctx := context.Background()
	good := s.sign(hdr(AlgMLDSA65, "pq"), goodClaims())
	unknown := s.sign(hdr(AlgEdDSA, "nope"), goodClaims())

	s.down.Store(true)
	for range 5 {
		if _, err := v.Verify(ctx, good); err == nil || errors.Is(err, ErrInvalidToken) {
			t.Fatalf("outage reported as %v", err)
		}
	}
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches during an outage, want 1", n)
	}
	s.down.Store(false)
	now = now.Add(jwksRetry)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := v.Verify(ctx, good); err != nil {
				t.Error(err)
			}
			_, _ = v.Verify(ctx, unknown)
		})
	}
	wg.Wait()
	if n := s.fetches.Load(); n != 2 {
		t.Fatalf("%d fetches, want 2", n)
	}
	now = now.Add(jwksCooldown)
	_, _ = v.Verify(ctx, unknown)
	if n := s.fetches.Load(); n != 3 {
		t.Fatalf("%d fetches after the cooldown, want 3", n)
	}
}

func TestNewVerifierConfig(t *testing.T) {
	if _, err := NewVerifier(VerifierConfig{}); err == nil {
		t.Error("ProjectID not required")
	}
	if _, err := NewVerifier(VerifierConfig{ProjectID: "p", Algorithms: []string{"none"}}); err == nil {
		t.Error("unknown algorithm accepted")
	}
}
