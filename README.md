<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img alt="Authio" src=".github/logo-light.png" width="220">
  </picture>
</p>

# authio-go

> Part of **[Authio Lobby](https://authio.com/products/lobby)** —
> Authio's drop-in passwordless authentication. Learn more at
> https://authio.com/products/lobby.

Authio Go server SDK. Mirrors the [Authio OpenAPI](https://github.com/authio-com/authio_proto) surface for backends written in Go.

## What's new — 2026-05-23 WorkOS-parity sprint

The OpenAPI source of truth ([`authio_proto`](https://github.com/authio-com/authio_proto)) gained four new product
surfaces this sprint:

- **Embeddable widgets** (`POST /v1/widget-tokens`, `GET /widget/*`) —
  see [docs.authio.com/widgets/overview](https://docs.authio.com/widgets/overview).
- **Synchronous customer-hosted Actions**
  (`POST /v1/session/actions` and the `pre_token_mint` HMAC envelope) —
  see [docs.authio.com/actions/overview](https://docs.authio.com/actions/overview).
  The Go signature-verification snippet is on
  [docs.authio.com/actions/signature-verification](https://docs.authio.com/actions/signature-verification).
- **Dynamic Client Registration + CIMD** (`/oauth2/register`,
  `/oauth2/cimd/resolve`) — see
  [docs.authio.com/concepts/dynamic-client-registration](https://docs.authio.com/concepts/dynamic-client-registration)
  and [docs.authio.com/concepts/client-id-metadata-document](https://docs.authio.com/concepts/client-id-metadata-document).
- **Roles + permissions catalog** (`/v1/session/roles`,
  `/v1/session/permissions`, `/v1/session/organizations/.../roles`) —
  see [docs.authio.com/concepts/roles-and-permissions](https://docs.authio.com/concepts/roles-and-permissions).

Idiomatic Go bindings for every new endpoint are coming in the next
release; in the meantime drive them via `client.Do(ctx, ...)` against
the OpenAPI shape.

## Install

```bash
go get github.com/Authio-com/authio_go
```

Versions before v0.3.0 declared the module path `github.com/tcast/authio_go`. To upgrade, change your imports to `github.com/Authio-com/authio_go`.

## Quick start

```go
import authio "github.com/Authio-com/authio_go"

client, _ := authio.New(os.Getenv("AUTHIO_SECRET_KEY"))
mems, err := client.ListMemberships(ctx, "user_01HX...")
```

## Verify access tokens

`Verifier` checks a token's signature, issuer, audience, expiry and project
on your server. It caches Authio's signing keys, so there is no call to
Authio per request.

```go
verifier, err := authio.NewVerifier(authio.VerifierConfig{
	ProjectID: os.Getenv("AUTHIO_PROJECT_ID"),
})

func handler(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims, err := verifier.Verify(r.Context(), token)
	if errors.Is(err, authio.ErrInvalidToken) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	} else if err != nil {
		http.Error(w, "try again", http.StatusServiceUnavailable) // keys unavailable
		return
	}
	// claims.Subject, claims.OrgID, claims.Role, claims.HasScope("read"), claims.M2M
}
```

A revoked session is accepted until its token expires.

### Post-quantum tokens

Tokens signed with ML-DSA-65 are verified with no extra setup, on Go 1.26 and
newer. To refuse everything else, for example on a service only your agents
call:

```go
authio.VerifierConfig{ProjectID: id, Algorithms: []string{authio.AlgMLDSA65}}
```

These tokens are about 5 KB, so check the header limit of any proxy in front
of your service. See [the docs](https://docs.authio.com/concepts/post-quantum)
to turn them on.

## Multi-org-aware

A user belongs to many organizations. `Session.UserID` always identifies the
person; `Session.OrgID` is the active organization, which can be empty when
the user has authenticated but not yet selected an org. Use `client.AddMember`
and the `/v1/sessions/switch-org` endpoint to manage the multi-org lifecycle.

## License

MIT
