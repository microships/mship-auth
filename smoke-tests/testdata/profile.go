// Seed an isolated profile for the reader smoke test without live Google consent.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/token"
	accessjwt "github.com/microships/mship-auth/internal/out/jwt"
	"github.com/microships/mship-auth/internal/out/sqlite"
)

func main() {
	ctx := context.Background()
	work, origin := os.Args[1], os.Args[2]
	db, err := sqlite.Open(ctx, filepath.Join(work, "primary.db"))
	check(err)
	defer db.Close()
	id, err := db.FindOrCreate(ctx, iam.User{ID: auth.NewUserID()}, iam.ProviderIdentity{Provider: iam.Google, Subject: "smoke-user"})
	check(err)
	pem, err := os.ReadFile(filepath.Join(work, "signing.pem"))
	check(err)
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pem)
	check(err)
	issuer := accessjwt.Issuer{PrivateKey: key, Issuer: origin, Audience: "mship-auth-smoke", TTL: time.Minute}
	value, err := issuer.Execute(ctx, token.Claims{Subject: id})
	check(err)
	fmt.Println(id, value)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
