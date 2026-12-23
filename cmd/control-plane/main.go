package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	httpAddr := flag.String("http-addr", envOrDefault("OPENMSP_HTTP_ADDR", ":8080"), "Control Plane ConnectRPC + TMF v5 HTTP/2 listen address")
	internalWorkerAddr := flag.String("internal-worker-addr", envOrDefault("OPENMSP_INTERNAL_WORKER_ADDR", ":8443"), "Dedicated east-west SPIFFE mTLS 1.3 InternalWorkerServer HTTP/2 listen address")
	edgeAddr := flag.String("edge-addr", envOrDefault("OPENMSP_EDGE_ADDR", ":8444"), "Isolated SPIFFE-mTLS 1.3 EdgeGateway HTTP/2 listen address")
	metricsAddr := flag.String("metrics-addr", envOrDefault("OPENMSP_METRICS_ADDR", ":9090"), "Dedicated internal Prometheus /metrics listen address")
	internalCertFile := flag.String("internal-tls-cert", os.Getenv("OPENMSP_INTERNAL_TLS_CERT_FILE"), "Path to internal :8443 X.509 server certificate PEM")
	internalKeyFile := flag.String("internal-tls-key", os.Getenv("OPENMSP_INTERNAL_TLS_KEY_FILE"), "Path to internal :8443 X.509 server private key PEM")
	internalCAFile := flag.String("internal-tls-ca", os.Getenv("OPENMSP_INTERNAL_TLS_CA_FILE"), "Path to internal :8443 SPIFFE CA bundle PEM")
	edgeCertFile := flag.String("edge-tls-cert", os.Getenv("OPENMSP_EDGE_TLS_CERT_FILE"), "Path to EdgeGateway X.509 server certificate PEM")
	edgeKeyFile := flag.String("edge-tls-key", os.Getenv("OPENMSP_EDGE_TLS_KEY_FILE"), "Path to EdgeGateway X.509 server private key PEM")
	edgeCAFile := flag.String("edge-spiffe-ca", os.Getenv("OPENMSP_EDGE_SPIFFE_CA_FILE"), "Path to EdgeGateway SPIFFE trust bundle CA PEM")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	state, err := server.NewState(ctx)
	if err != nil {
		logger.Error("failed to initialize OpenMSP control-plane kernel", "error", err)
		os.Exit(1)
	}
	stopBackgroundLoops := state.StartBackgroundLoops(ctx, logger)

	var internalTLSConfig *tls.Config
	if (*internalCertFile != "" && *internalKeyFile != "" && *internalCAFile != "") || state.Config.Profile == "production-ha" {
		internalTLSConfig, err = crypto.LoadSpiffeServerTLSFromFiles(*internalCertFile, *internalKeyFile, *internalCAFile)
		if err != nil {
			logger.Error("failed to configure SPIFFE mTLS 1.3 on :8443 InternalWorkerServer", "profile", state.Config.Profile, "error", err)
			os.Exit(1)
		}
	} else if state.SpiffeDev != nil {
		internalTLSConfig = state.SpiffeDev.ServerTLS
	}

	var edgeTLSConfig *tls.Config
	if *edgeCertFile != "" || *edgeKeyFile != "" || *edgeCAFile != "" || state.Config.Profile == "production-ha" {
		edgeTLSConfig, err = crypto.LoadSpiffeServerTLSFromFiles(*edgeCertFile, *edgeKeyFile, *edgeCAFile)
		if err != nil {
			logger.Error("failed to configure SPIFFE mTLS 1.3 on EdgeGateway", "profile", state.Config.Profile, "error", err)
			os.Exit(1)
		}
	} else if state.SpiffeDev != nil {
		edgeTLSConfig = state.SpiffeDev.ServerTLS
		logger.Info("using ephemeral k3d-dev Ed25519 SPIFFE Root CA for EdgeGateway TLS 1.3 mTLS", "trust_domain", state.SpiffeDev.TrustDomain)
	}

	cpServer := server.NewControlPlaneServer(state)
	cpHandler := h2c.NewHandler(cpServer.Handler(), &http2.Server{})
	internalWorkerHandler := server.NewInternalWorkerServer(state, cpServer).Handler()
	edgeHandler := server.NewEdgeGatewayServer(state).Handler()

	cpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           cpHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	internalWorkerSrv := &http.Server{
		Addr:              *internalWorkerAddr,
		Handler:           internalWorkerHandler,
		TLSConfig:         internalTLSConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	_ = http2.ConfigureServer(internalWorkerSrv, &http2.Server{})

	edgeSrv := &http.Server{
		Addr:              *edgeAddr,
		Handler:           edgeHandler,
		TLSConfig:         edgeTLSConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	_ = http2.ConfigureServer(edgeSrv, &http2.Server{})

	metricsSrv := &http.Server{
		Addr:              *metricsAddr,
		Handler:           cpServer.MetricsHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 15,
	}

	errCh := make(chan error, 4)
	go func() {
		logger.Info("openmsp-control-plane listening", "addr", *httpAddr, "profile", state.Config.Profile, "protocols", "ConnectRPC+gRPC+TMF_v5")
		if serveErr := cpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	if *internalWorkerAddr != "" && *internalWorkerAddr != "disabled" && internalTLSConfig != nil {
		go func() {
			rawLn, listenErr := net.Listen("tcp", *internalWorkerAddr)
			if listenErr != nil {
				errCh <- listenErr
				return
			}
			tlsLn := tls.NewListener(rawLn, internalTLSConfig)
			logger.Info("openmsp-internal-worker listening", "addr", *internalWorkerAddr, "plane", "SPIFFE-X509-mTLS-1.3")
			if serveErr := internalWorkerSrv.Serve(tlsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- serveErr
			}
		}()
	}
	go func() {
		rawLn, listenErr := net.Listen("tcp", *edgeAddr)
		if listenErr != nil {
			errCh <- listenErr
			return
		}
		tlsLn := tls.NewListener(rawLn, edgeTLSConfig)
		logger.Info("openmsp-edge-gateway listening", "addr", *edgeAddr, "plane", "SPIFFE-X509-mTLS-1.3")
		if serveErr := edgeSrv.Serve(tlsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	go func() {
		logger.Info("openmsp-metrics listening", "addr", *metricsAddr, "path", "/metrics")
		if serveErr := metricsSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down OpenMSP listeners gracefully")
	case fatalErr := <-errCh:
		logger.Error("listener terminated unexpectedly", "error", fatalErr)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = cpSrv.Shutdown(shutdownCtx)
	_ = internalWorkerSrv.Shutdown(shutdownCtx)
	_ = edgeSrv.Shutdown(shutdownCtx)
	_ = metricsSrv.Shutdown(shutdownCtx)
	stopBackgroundLoops()
	_ = telemetry.Default().Shutdown(shutdownCtx)
	state.Close(shutdownCtx)
}
