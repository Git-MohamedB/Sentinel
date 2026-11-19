package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Git-MohamedB/Sentinel/firewall-agent/internal/enforcer"
	"github.com/Git-MohamedB/Sentinel/firewall-agent/internal/metrics"
	"github.com/Git-MohamedB/Sentinel/firewall-agent/internal/parser"
)

func main() {
	banFile := flag.String("ban-file", "sentinel/banned_ips.txt", "Path to Sentinel banned IPs file")
	mode := flag.String("mode", "dry-run", "Enforcement mode: dry-run or nftables")
	nftTable := flag.String("nft-table", "sentinel", "nftables inet table name")
	nftSet := flag.String("nft-set", "banned_v4", "nftables set name")
	ttl := flag.Duration("ttl", time.Hour, "Ban duration applied to each nftables element")
	metricsAddr := flag.String("metrics-addr", "127.0.0.1:9108", "HTTP listen address for Prometheus metrics")
	pollInterval := flag.Duration("poll-interval", 2*time.Second, "Polling interval for the ban file")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var enf enforcer.Enforcer
	switch *mode {
	case "dry-run":
		enf = enforcer.NewDryRunEnforcer(logger)
	case "nftables":
		var err error
		enf, err = enforcer.NewNftablesEnforcer(*nftTable, *nftSet, nil, logger)
		if err != nil {
			logger.Error("invalid nftables configuration", "error", err)
			os.Exit(1)
		}
	default:
		logger.Error("unsupported enforcement mode", "mode", *mode)
		os.Exit(1)
	}

	reg := metrics.NewRegistry()
	srv := &http.Server{
		Addr:              *metricsAddr,
		Handler:           reg.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	go func() {
		logger.Info("starting firewall-agent metrics server", "addr", *metricsAddr, "mode", *mode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server error", "error", err)
			cancel()
		}
	}()

	applied := make(map[string]struct{})
	lastRejected := 0

	syncOnce := func() {
		res, err := parser.ParseBanFile(*banFile)
		if err != nil {
			if !os.IsNotExist(err) {
				logger.Warn("failed to read ban file", "path", *banFile, "error", err)
			}
			return
		}

		if res.Rejected > lastRejected {
			reg.BansRejected.Add(uint64(res.Rejected - lastRejected))
		}
		lastRejected = res.Rejected

		for _, addr := range res.Addrs {
			key := addr.String()
			if _, ok := applied[key]; ok {
				continue
			}
			callCtx, callCancel := context.WithTimeout(ctx, 5*time.Second)
			err := enf.ApplyBan(callCtx, addr, *ttl)
			callCancel()
			if err != nil {
				reg.EnforcementErrors.Add(1)
				logger.Error("failed to apply ban", "ip", key, "error", err)
				continue
			}
			applied[key] = struct{}{}
			reg.BansApplied.Add(1)
		}

		reg.ActiveBans.Store(int64(len(applied)))
		reg.LastSyncUnix.Store(time.Now().Unix())
	}

	syncOnce()
	ticker := time.NewTicker(*pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down firewall-agent")
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = srv.Shutdown(shutdownCtx)
			shutdownCancel()
			return
		case <-ticker.C:
			syncOnce()
		}
	}
}
