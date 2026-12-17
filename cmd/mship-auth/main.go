package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/local/strategies"
	"github.com/microships/mship-auth/internal/core/auth/users"
	"github.com/microships/mship-auth/internal/in/httpapi"
	accessjwt "github.com/microships/mship-auth/internal/out/jwt"
	"github.com/microships/mship-auth/internal/out/sqlite"
)

func main() {
	check := flag.Bool("check", false, "validate assembly settings without opening SQLite or listening")
	flag.Parse()
	if err := run(*check); err != nil {
		slog.Error("auth service stopped", "error", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	config, err := loadConfig()
	if err != nil {
		return err
	}
	if check {
		fmt.Println("Auth configuration OK (" + config.mode + ")")
		if config.mode == "primary" {
			fmt.Printf("Password accounts enabled: %t\n", config.sender != nil)
			if config.sender != nil {
				fmt.Printf("Confirmation sender: %T\n", config.sender)
			}
			if config.googleMock {
				fmt.Println("Google: local mock (one test identity)")
			}
			for _, id := range slices.Sorted(maps.Keys(config.providers)) {
				fmt.Printf("%s callback: %s/v1/iam/%s/callback\n", id, config.origin.String(), id)
			}
		}
		return nil
	}
	if config.mode == "reader" {
		return runReader(ctx, config)
	}
	return runPrimary(ctx, config)
}

func runPrimary(ctx context.Context, config config) error {
	db, err := sqlite.Open(ctx, config.database)
	if err != nil {
		return err
	}
	defer db.Close()

	projector, err := db.OpenProfileProjector(ctx, config.profileDatabase)
	if err != nil {
		return err
	}
	defer projector.Close()
	if err := projector.Sync(ctx); err != nil {
		return err
	}
	profiles, err := sqlite.OpenProfileReader(ctx, config.profileDatabase)
	if err != nil {
		return err
	}
	defer profiles.Close()
	projectionContext, stopProjection := context.WithCancel(ctx)
	projectionDone := make(chan struct{})
	go func() {
		defer close(projectionDone)
		projector.Run(projectionContext)
	}()
	defer func() {
		stopProjection()
		<-projectionDone
	}()

	api := httpapi.API{
		ProfileQuery:  users.ProfileQuery{Reader: profiles},
		UpdateProfile: users.ChangeDisplayName{Writer: db},
		Federated:     federated.NewFlow(config.providers, db, db),
		Development:   config.development,
		Issuer:        accessjwt.Issuer{PrivateKey: config.privateKey, Issuer: config.origin.String(), Audience: config.audience, TTL: config.ttl},
		Verifier:      accessjwt.Verifier{KeySet: config.keys, Issuer: config.origin.String(), Audience: config.audience},
		JWKS:          config.keys.JWKS,
		SecureCookies: config.origin.Scheme == "https",
	}
	if config.sender != nil {
		slog.Info("email confirmation configured", "sender", fmt.Sprintf("%T", config.sender))
		link := config.origin
		link.Path = httpapi.ConfirmationPath
		api.Local = &local.Flow{
			Setup:        strategies.Setup{Store: db},
			Registration: strategies.Register{Store: db},
			Login:        strategies.Authenticate{Store: db},
			Confirmation: strategies.EmailConfirmation{Store: db, Sender: config.sender, Link: link},
		}
	}
	return serve(ctx, config.address, api.Handler())
}

func runReader(ctx context.Context, config config) error {
	profiles, err := sqlite.OpenProfileReader(ctx, config.profileDatabase)
	if err != nil {
		return err
	}
	defer profiles.Close()
	verifier, err := accessjwt.NewRemoteVerifier(config.origin.String(), config.audience)
	if err != nil {
		return err
	}
	api := httpapi.API{ProfileQuery: users.ProfileQuery{Reader: profiles}, Verifier: verifier}
	return serve(ctx, config.address, api.ReadHandler())
}

func serve(ctx context.Context, address string, handler http.Handler) error {
	server := &http.Server{
		Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}

	done := make(chan error, 1)
	go func() {
		slog.Info("auth service listening", "address", server.Addr)
		done <- server.ListenAndServe()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return fmt.Errorf("shut down server: %w", err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
