# Laravel Go Passkeys

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-passkeys?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-passkeys/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-passkeys/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-passkeys/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-passkeys?style=flat-square)](LICENSE.md)

Passkeys (WebAuthn credentials) for a [Laravel for Go](https://go.laravel.com) app: users register them and sign in with them, passwordless or as a second factor. The package keeps a `passkeys` table, runs the registration and login ceremonies with their single-use challenge in the session, and tracks the sign count and last use.

Go take on [spatie/laravel-passkeys](https://github.com/spatie/laravel-passkeys), the base of [filament-multifactor-passkeys](https://github.com/jeffersongoncalves/filament-multifactor-passkeys). The ceremonies are verified by [go-webauthn](https://github.com/go-webauthn/webauthn).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-passkeys
```

```go
import "github.com/jeffersongoncalves/laravel-go-passkeys"

laravel.Options{
	Packages: []laravel.Package{passkeys.New()},
}
```

| Env | Default | |
|---|---|---|
| `PASSKEYS_RP_ID` | host of `APP_URL` | the relying party id passkeys are bound to |
| `PASSKEYS_RP_NAME` | `APP_NAME` | the name authenticators show |
| `PASSKEYS_ORIGINS` | origin of `APP_URL` | comma-separated origins allowed to answer |

`Config.UserVerification` sets the PIN/biometrics requirement (`preferred` by default). Passkeys are created as discoverable credentials, so they can sign in without a username.

## Usage

The routes need a session (web routes have one). The browser side calls `navigator.credentials.create()` / `.get()` with the options (in browsers with `PublicKeyCredential.parseCreationOptionsFromJSON`, or a helper like `@simplewebauthn/browser`) and posts the result as JSON.

```go
owner := passkeys.Owner{ID: user.AuthIdentifier(), Name: user.Email, DisplayName: user.Name}
pk := passkeys.From(r)

// add a passkey (signed-in user)
options, err := pk.BeginRegistration(r, owner)          // web.JSON(options)
key, err := pk.FinishRegistration(r, owner, "Laptop", body) // the created credential's JSON

// passwordless login
options, err = pk.BeginLogin(r)
key, err = pk.FinishLogin(r, body) // key.AuthenticatableID is the user to log in with auth.Login

// second factor after a password: only this user's passkeys may answer
options, err = pk.BeginLoginFor(r, owner)

keys, err := passkeys.Of(ctx, owner.ID)
has, err := passkeys.Has(ctx, owner.ID)
err = passkeys.Delete(ctx, owner.ID, key.ID)
```

A `Finish` without its `Begin` in the same session, or a replayed answer, fails with `passkeys.ErrNoCeremony`. A wrong origin, relying party, challenge or signature fails with go-webauthn's error.

## Differences from the PHP package

- `authenticatable_id` is a string column without a foreign key, so any id type fits.
- The credential is stored as go-webauthn's JSON in `data`; passkeys registered by the PHP package can't be read.
- Errors come back as `error`.

## Testing

```bash
go test ./...
```

The tests register and sign in with a virtual authenticator ([virtualwebauthn](https://github.com/descope/virtualwebauthn)).

## License

MIT. See [LICENSE.md](LICENSE.md).
