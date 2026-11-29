// Command networkrelayprovisioner runs the device-certificate ACME CA and
// enrollment UI.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/term"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"lds.li/keyset"
	"lds.li/keyset/insecurecleartext"
	"lds.li/keyset/k8sstore"
	"lds.li/keyset/memstore"

	"lds.li/networkrelayprovisioner/internal/acme"
	"lds.li/networkrelayprovisioner/internal/appleattest"
	"lds.li/networkrelayprovisioner/internal/ca"
	"lds.li/networkrelayprovisioner/internal/config"
	"lds.li/networkrelayprovisioner/internal/enrolltoken"
	"lds.li/networkrelayprovisioner/internal/keys"
	"lds.li/networkrelayprovisioner/internal/kms"
	"lds.li/networkrelayprovisioner/internal/trustbundle"
	"lds.li/networkrelayprovisioner/internal/web"
)

func main() {
	var (
		configPath   = flag.String("config", "config.yaml", "Path to the YAML config.")
		listen       = flag.String("listen", "127.0.0.1:8080", "HTTP listen address (plaintext; TLS/mTLS terminates in front).")
		namespace    = flag.String("namespace", os.Getenv("POD_NAMESPACE"), "Namespace for the keyset Secret.")
		keysetSecret = flag.String("keyset-secret", "networkrelayprovisioner-keys", "Secret holding the app's rotating signing keys.")
		kubeconfig   = flag.String("kubeconfig", "", "Kubeconfig for running outside the cluster.")
		dev          = flag.Bool("dev", false, "Local development: in-memory CA key, trust bundle and keysets; no KMS or Kubernetes.")
		debug        = flag.Bool("debug", false, "Debug logging.")
	)
	flag.Parse()
	setupLogging(*debug)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *configPath, *listen, *namespace, *keysetSecret, *kubeconfig, *dev); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func setupLogging(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler = slog.NewJSONHandler(os.Stderr, opts)
	if term.IsTerminal(int(os.Stderr.Fd())) {
		h = slog.NewTextHandler(os.Stderr, opts)
	}
	slog.SetDefault(slog.New(h))
}

func run(ctx context.Context, configPath, listen, namespace, keysetSecret, kubeconfig string, dev bool) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	var (
		signer     crypto.Signer
		bundle     trustbundle.Store
		keysetStor keyset.AdminStore
	)
	if dev {
		slog.Warn("development mode: ephemeral CA key and keysets")
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return err
		}
		signer, bundle, keysetStor = k, &trustbundle.Memory{}, memstore.New(insecurecleartext.Keeper)
	} else {
		if namespace == "" {
			return errors.New("--namespace (or POD_NAMESPACE) is required")
		}
		rc, err := restConfig(kubeconfig)
		if err != nil {
			return err
		}
		kc, err := kubernetes.NewForConfig(rc)
		if err != nil {
			return fmt.Errorf("kubernetes client: %w", err)
		}
		ks, err := kms.NewSigner(ctx, cfg.CA.KMSKeyVersion)
		if err != nil {
			return err
		}
		defer ks.Close()
		signer = ks
		bundle = &trustbundle.CTB{Client: kc, Name: cfg.CA.TrustBundleName, SignerName: cfg.CA.SignerName}
		// The Secret is the protection boundary (as in ingress); wrapping with
		// a key from another Secret would add nothing.
		if keysetStor, err = k8sstore.New(kc, namespace, keysetSecret, insecurecleartext.Keeper); err != nil {
			return fmt.Errorf("keyset store: %w", err)
		}
	}

	authority, err := ca.New(ctx, signer, bundle, ca.Options{
		CommonName:   cfg.CA.CommonName,
		CAValidity:   cfg.CA.CAValidity.Duration,
		LeafValidity: cfg.CA.LeafValidity.Duration,
	})
	if err != nil {
		return fmt.Errorf("device CA: %w", err)
	}
	slog.Info("device CA ready", "serial", authority.Certificate().SerialNumber.Text(16),
		"not_after", authority.Certificate().NotAfter, "bundle_size", len(authority.Bundle()))

	appKeys, err := keys.Start(ctx, slog.Default(), keysetStor)
	if err != nil {
		return err
	}
	tokens, err := enrolltoken.New(cfg.BaseURL, appKeys.EnrollToken.Signer, appKeys.EnrollToken.Keys)
	if err != nil {
		return err
	}
	acmeSrv := acme.New(cfg.BaseURL, authority, tokens, &appleattest.Verifier{}, cfg.Denied)
	srv, err := web.New(ctx, web.Deps{
		Config: cfg, CA: authority, Tokens: tokens, ACME: acmeSrv, OIDCClient: appKeys.OIDCClient,
	})
	if err != nil {
		return err
	}

	hs := &http.Server{
		Addr:              listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", listen, "base_url", cfg.BaseURL)
		errc <- hs.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

func restConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}
