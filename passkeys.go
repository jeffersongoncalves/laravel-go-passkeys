// Package passkeys lets users of a Laravel for Go app register passkeys (WebAuthn credentials)
// and sign in with them, passwordless or as a second factor: a passkeys table, the registration
// and login ceremonies with their challenge kept in the session, and sign-count tracking.
//
// A Go take on spatie/laravel-passkeys, the base of filament-multifactor-passkeys. The
// ceremonies are verified by github.com/go-webauthn/webauthn.
package passkeys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"
	"go.laravel.com/web"
)

// Passkey is a registered credential. AuthenticatableID is the owner's id.
type Passkey struct {
	ID                int64                        `json:"id"`
	AuthenticatableID string                       `json:"authenticatable_id"`
	Name              string                       `json:"name"`
	CredentialID      string                       `json:"credential_id"` // base64url
	Data              db.JSON[webauthn.Credential] `json:"-"`
	LastUsedAt        *time.Time                   `json:"last_used_at"`
	CreatedAt         time.Time                    `json:"created_at"`
	UpdatedAt         time.Time                    `json:"updated_at"`
}

func (Passkey) TableName() string { return "passkeys" }

// Migrations creates the passkeys table.
var Migrations = []db.Migration{{Name: "2026_12_12_950000_create_passkeys_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "passkeys", func(t *schema.Blueprint) {
		t.ID()
		t.String("authenticatable_id").Index()
		t.Text("name")
		t.String("credential_id").Unique()
		t.JSON("data")
		t.Timestamp("last_used_at").Nullable()
		t.Timestamps()
	})
}}}

// Config is the relying party: the site the passkeys belong to.
type Config struct {
	RPID    string   // PASSKEYS_RP_ID, default the host of APP_URL
	RPName  string   // PASSKEYS_RP_NAME, default APP_NAME
	Origins []string // PASSKEYS_ORIGINS (comma separated), default the origin of APP_URL
	// UserVerification asks the authenticator to verify the user (PIN, biometrics): required,
	// preferred (default) or discouraged.
	UserVerification protocol.UserVerificationRequirement
}

// Package installs the migration and builds the WebAuthn relying party.
type Package struct {
	configure []func(cfg *Config)
	config    Config
	web       *webauthn.WebAuthn
}

// New returns the package; configure runs after the environment is read.
func New(configure ...func(cfg *Config)) *Package { return &Package{configure: configure} }

func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	appURL, _ := url.Parse(app.Config().App.URL)
	cfg := Config{RPName: env.String("PASSKEYS_RP_NAME", app.Config().App.Name), UserVerification: protocol.VerificationPreferred}
	if appURL != nil {
		cfg.RPID = appURL.Hostname()
		if appURL.Host != "" {
			cfg.Origins = []string{appURL.Scheme + "://" + appURL.Host}
		}
	}
	cfg.RPID = env.String("PASSKEYS_RP_ID", cfg.RPID)
	if origins := env.String("PASSKEYS_ORIGINS", ""); origins != "" {
		cfg.Origins = strings.Split(origins, ",")
	}
	for _, c := range p.configure {
		c(&cfg)
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPName,
		RPOrigins:     cfg.Origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired, // discoverable: passwordless login
			UserVerification: cfg.UserVerification,
		},
	})
	if err != nil {
		return fmt.Errorf("passkeys: %w (set APP_URL or PASSKEYS_RP_ID and PASSKEYS_ORIGINS)", err)
	}
	p.config, p.web = cfg, w
	app.Migrations(Migrations...)
	app.Services(p)
	return nil
}

// From returns the registered package.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Owner is the user a passkey belongs to: its id and the names the authenticator shows.
type Owner struct {
	ID          string
	Name        string // e.g. the email
	DisplayName string
}

type user struct {
	owner Owner
	creds []webauthn.Credential
}

func (u user) WebAuthnID() []byte                         { return []byte(u.owner.ID) }
func (u user) WebAuthnName() string                       { return u.owner.Name }
func (u user) WebAuthnDisplayName() string                { return u.owner.DisplayName }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func load(ctx context.Context, o Owner) (user, error) {
	keys, err := Of(ctx, o.ID)
	if err != nil {
		return user{}, err
	}
	u := user{owner: o}
	for _, k := range keys {
		u.creds = append(u.creds, k.Data.V)
	}
	return u, nil
}

// Of lists a user's passkeys, oldest first.
func Of(ctx context.Context, ownerID string) ([]Passkey, error) {
	return model.Query[Passkey]().WhereEq("authenticatable_id", ownerID).OrderBy("id").Get(ctx)
}

// Has reports whether a user has a passkey (hasPasskeyAuthentication in the Filament plugin).
func Has(ctx context.Context, ownerID string) (bool, error) {
	return model.Query[Passkey]().WhereEq("authenticatable_id", ownerID).Exists(ctx)
}

// Delete removes one of a user's passkeys.
func Delete(ctx context.Context, ownerID string, id int64) error {
	_, err := model.Query[Passkey]().WhereEq("authenticatable_id", ownerID).WhereEq("id", id).Delete(ctx)
	return err
}

const (
	registrationKey = "passkeys.registration"
	loginKey        = "passkeys.login"
)

func put(r *web.Request, key string, s *webauthn.SessionData) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	r.Session().Put(key, string(data))
	return nil
}

// ErrNoCeremony is returned by a Finish call without its Begin in this session (or a second
// Finish: a challenge is single use).
var ErrNoCeremony = errors.New("passkeys: no ceremony in progress")

func pull(r *web.Request, key string) (webauthn.SessionData, error) {
	var s webauthn.SessionData
	raw, _ := r.Session().Get(key).(string)
	r.Session().Forget(key)
	if raw == "" {
		return s, ErrNoCeremony
	}
	return s, json.Unmarshal([]byte(raw), &s)
}

// BeginRegistration starts adding a passkey for owner and returns the options for the browser's
// navigator.credentials.create() (send them as JSON). The owner's passkeys are excluded.
func (p *Package) BeginRegistration(r *web.Request, owner Owner) (*protocol.CredentialCreation, error) {
	u, err := load(r, owner)
	if err != nil {
		return nil, err
	}
	options, session, err := p.web.BeginRegistration(u, webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()))
	if err != nil {
		return nil, err
	}
	return options, put(r, registrationKey, session)
}

// FinishRegistration verifies the browser's answer (the JSON of the created credential) and
// stores the passkey under name.
func (p *Package) FinishRegistration(r *web.Request, owner Owner, name string, response []byte) (Passkey, error) {
	session, err := pull(r, registrationKey)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(response))
	if err != nil {
		return Passkey{}, err
	}
	u, err := load(r, owner)
	if err != nil {
		return Passkey{}, err
	}
	cred, err := p.web.CreateCredential(u, session, parsed)
	if err != nil {
		return Passkey{}, err
	}
	k := Passkey{AuthenticatableID: owner.ID, Name: name, CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		Data: db.JSON[webauthn.Credential]{V: *cred}}
	return k, model.Create(r, &k)
}

// BeginLogin starts a passwordless login and returns the options for the browser's
// navigator.credentials.get(): any passkey of this site may answer.
func (p *Package) BeginLogin(r *web.Request) (*protocol.CredentialAssertion, error) {
	options, session, err := p.web.BeginDiscoverableLogin()
	if err != nil {
		return nil, err
	}
	return options, put(r, loginKey, session)
}

// BeginLoginFor starts a login limited to one user's passkeys (the second factor after a
// password).
func (p *Package) BeginLoginFor(r *web.Request, owner Owner) (*protocol.CredentialAssertion, error) {
	u, err := load(r, owner)
	if err != nil {
		return nil, err
	}
	options, session, err := p.web.BeginLogin(u)
	if err != nil {
		return nil, err
	}
	return options, put(r, loginKey, session)
}

// FinishLogin verifies the browser's answer (the JSON of the assertion) and returns the passkey
// used; its AuthenticatableID is the user to log in. The sign count and last_used_at are updated.
func (p *Package) FinishLogin(r *web.Request, response []byte) (Passkey, error) {
	session, err := pull(r, loginKey)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(response))
	if err != nil {
		return Passkey{}, err
	}
	credentialID := base64.RawURLEncoding.EncodeToString(parsed.RawID)
	k, err := model.Query[Passkey]().WhereEq("credential_id", credentialID).First(r)
	if db.IsNotFound(err) {
		return Passkey{}, fmt.Errorf("passkeys: unknown credential")
	}
	if err != nil {
		return Passkey{}, err
	}
	u, err := load(r, Owner{ID: k.AuthenticatableID})
	if err != nil {
		return Passkey{}, err
	}
	var cred *webauthn.Credential
	if len(session.UserID) == 0 {
		cred, err = p.web.ValidateDiscoverableLogin(func(_, userHandle []byte) (webauthn.User, error) {
			if string(userHandle) != k.AuthenticatableID {
				return nil, errors.New("passkeys: the user handle doesn't own this credential")
			}
			return u, nil
		}, session, parsed)
	} else {
		cred, err = p.web.ValidateLogin(u, session, parsed)
	}
	if err != nil {
		return Passkey{}, err
	}
	now := time.Now().UTC()
	k.Data.V.Authenticator.SignCount = cred.Authenticator.SignCount
	k.Data.V.Authenticator.CloneWarning = cred.Authenticator.CloneWarning
	err = model.Update(r, &k, db.Values{"data": k.Data, "last_used_at": now})
	return k, err
}
