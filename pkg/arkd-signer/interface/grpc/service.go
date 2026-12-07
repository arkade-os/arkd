package grpcservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/pkg/arkd-signer/config"
	"github.com/arkade-os/arkd/pkg/arkd-signer/interface/grpc/handlers"
	"github.com/arkade-os/arkd/pkg/arkd-signer/interface/grpc/interceptors"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	grpchealth "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/stats"
	grpcotel "google.golang.org/grpc/stats/opentelemetry"
)

type service struct {
	cfg     *config.Config
	server  *http.Server
	grpcSrv *grpc.Server
}

func NewService(cfg *config.Config) *service {
	return &service{cfg: cfg}
}

func (s *service) Start() error {
	grpcSrv := grpc.NewServer(
		grpc.Creds(insecure.NewCredentials()),
		interceptors.UnaryInterceptor(),
		interceptors.StreamInterceptor(),
		grpcotel.ServerOption(grpcotel.Options{MetricsOptions: grpcotel.MetricsOptions{
			MeterProvider: s.cfg.MeterProvider,
			Metrics:       stats.NewMetricSet(grpcotel.ServerCallDurationMetricName),
		}}),
	)
	signerv1.RegisterSignerServiceServer(
		grpcSrv, handlers.NewSignerHandler(s.cfg.SignerSvc),
	)
	grpchealth.RegisterHealthServer(grpcSrv, handlers.NewHealthHandler())

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	s.server = &http.Server{
		Addr:      fmt.Sprintf(":%d", s.cfg.Port),
		Handler:   router(grpcSrv),
		Protocols: protocols,
	}
	s.grpcSrv = grpcSrv

	listener, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.server.Addr, err)
	}

	go func() {
		if err := s.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Fatal("signer server stopped unexpectedly")
		}
	}()
	return nil
}

func (s *service) Stop() {
	if s.server != nil {
		_ = s.server.Shutdown(context.Background())
	}
	if s.grpcSrv != nil {
		s.grpcSrv.GracefulStop()
	}
	s.cfg.SignerSvc.Stop()
}

// router serves gRPC only, plus /healthz for the container healthcheck.
func router(grpcServer http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		grpcServer.ServeHTTP(w, r)
	})
}
