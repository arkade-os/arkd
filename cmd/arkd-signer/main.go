package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arkade-os/arkd/pkg/arkd-signer/config"
	grpcservice "github.com/arkade-os/arkd/pkg/arkd-signer/interface/grpc"
	"github.com/arkade-os/arkd/pkg/arkd-signer/telemetry"
	log "github.com/sirupsen/logrus"
)

// Version is set at build time via -ldflags.
var Version = "dev"

func main() {
	// Before the config, so that an invalid config is exported too.
	shutdownTelemetry, err := telemetry.Setup(context.Background(), Version)
	if err != nil {
		log.Fatalf("failed to initialize telemetry: %s", err)
	}
	// Runs on log.Fatal and log.Exit, flushing the buffered logs.
	log.RegisterExitHandler(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdownTelemetry(ctx)
	})

	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatalf("invalid arkd-signer config: %s", err)
	}

	log.SetLevel(log.Level(cfg.LogLevel))

	svc, err := grpcservice.NewService(cfg)
	if err != nil {
		log.Fatalf("failed to create arkd-signer service: %s", err)
	}

	log.Infof("arkd-signer config: %s", cfg)

	log.Info("starting arkd-signer service...")
	if err := svc.Start(); err != nil {
		log.Fatalf("failed to start arkd-signer service: %s", err)
	}
	log.Infof("arkd-signer listens on: %v", cfg.Port)

	// Deferred so it runs before the telemetry flush, which then exports its logs.
	log.DeferExitHandler(svc.Stop)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(
		sigChan, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP, os.Interrupt,
	)
	<-sigChan

	log.Info("shutting down arkd-signer service...")
	log.Exit(0)
}
