package passkeys_test

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/descope/virtualwebauthn"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-passkeys"
)

var owner = passkeys.Owner{ID: "42", Name: "ana@example.com", DisplayName: "Ana"}

func body(r *web.Request) []byte { b, _ := io.ReadAll(r.Body); return b }

func newApp(t *testing.T) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{passkeys.New()},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/register/options", func(r *web.Request) *web.Response {
				o, err := passkeys.From(r).BeginRegistration(r, owner)
				if err != nil {
					return web.Fail(err)
				}
				return web.JSON(o)
			})
			route.Post("/register", func(r *web.Request) *web.Response {
				k, err := passkeys.From(r).FinishRegistration(r, owner, "Laptop", body(r))
				if err != nil {
					return web.Text(err.Error()).WithStatus(422)
				}
				return web.Text(k.CredentialID)
			})
			route.Get("/login/options", func(r *web.Request) *web.Response {
				o, err := passkeys.From(r).BeginLogin(r)
				if err != nil {
					return web.Fail(err)
				}
				return web.JSON(o)
			})
			route.Post("/login", func(r *web.Request) *web.Response {
				k, err := passkeys.From(r).FinishLogin(r, body(r))
				if err != nil {
					return web.Text(err.Error()).WithStatus(422)
				}
				return web.Text("user " + k.AuthenticatableID)
			})
		}},
	}, laraveltest.Env(map[string]string{
		"DATABASE_URL": "sqlite::memory:",
		"APP_URL":      "https://example.com",
		"APP_NAME":     "Shop",
	}), laraveltest.RefreshDatabase)
}

func TestRegisterThenLoginWithAVirtualAuthenticator(t *testing.T) {
	client := newApp(t)
	rp := virtualwebauthn.RelyingParty{ID: "example.com", Name: "Shop", Origin: "https://example.com"}
	authenticator := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: []byte(owner.ID)})
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	opts, err := virtualwebauthn.ParseAttestationOptions(client.Get("/register/options").AssertOK().Body)
	if err != nil || opts.RelyingPartyID != "example.com" || opts.UserName != owner.Name {
		t.Fatalf("attestation options = %+v, %v", opts, err)
	}
	attestation := virtualwebauthn.CreateAttestationResponse(rp, authenticator, cred, *opts)
	client.PostJSON("/register", json.RawMessage(attestation)).AssertOK()
	authenticator.AddCredential(cred)

	// A replay of the same answer fails: the challenge was single use.
	client.PostJSON("/register", json.RawMessage(attestation)).AssertStatus(422)

	ctx := client.Context()
	if has, _ := passkeys.Has(ctx, owner.ID); !has {
		t.Fatal("passkey not stored")
	}

	assertOpts, err := virtualwebauthn.ParseAssertionOptions(client.Get("/login/options").AssertOK().Body)
	if err != nil {
		t.Fatal(err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(rp, authenticator, cred, *assertOpts)
	client.PostJSON("/login", json.RawMessage(assertion)).AssertOK().AssertSee("user 42")

	keys, _ := passkeys.Of(ctx, owner.ID)
	if len(keys) != 1 || keys[0].LastUsedAt == nil || keys[0].Name != "Laptop" {
		t.Fatalf("passkeys = %+v", keys)
	}

	// A login without its options fails.
	client.PostJSON("/login", json.RawMessage(assertion)).AssertStatus(422).AssertSee(passkeys.ErrNoCeremony.Error())

	if err := passkeys.Delete(ctx, owner.ID, keys[0].ID); err != nil {
		t.Fatal(err)
	}
	if has, _ := passkeys.Has(ctx, owner.ID); has {
		t.Fatal("not deleted")
	}
}

func TestOtherOriginIsRefused(t *testing.T) {
	client := newApp(t)
	rp := virtualwebauthn.RelyingParty{ID: "example.com", Name: "Shop", Origin: "https://evil.example.net"}
	authenticator := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	opts, _ := virtualwebauthn.ParseAttestationOptions(client.Get("/register/options").Body)
	client.PostJSON("/register", json.RawMessage(virtualwebauthn.CreateAttestationResponse(rp, authenticator, cred, *opts))).
		AssertStatus(422)
	if has, _ := passkeys.Has(client.Context(), owner.ID); has {
		t.Fatal("stored a passkey from another origin")
	}
}
