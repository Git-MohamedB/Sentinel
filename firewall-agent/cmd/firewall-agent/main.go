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

type banSyncer struct {
	banFile      string
	ttl          time.Duration
	enf          enforcer.Enforcer
	reg          *metrics.Registry
	logger       *slog.Logger
	now          func() time.Time
	applied      map[string]time.Time
	lastRejected int
}

func newBanSyncer(banFile string, ttl time.Duration, enf enforcer.Enforcer, reg *metrics.Registry, logger *slog.Logger) *banSyncer {
	return &banSyncer{
		banFile: banFile,
		ttl:     ttl,
		enf:     enf,
		reg:     reg,
		logger:  logger,
		now:     time.Now,
		applied: make(map[string]time.Time),
	}
}

func (s *banSyncer) Sync(ctx context.Context) {
	now := s.now()
	for ip, expiry := range s.applied {
		if !now.Before(expiry) {
			delete(s.applied, ip)
		}
	}

	res, err := parser.ParseBanFile(s.banFile)
	if err != nil {
		if !os.IsNotExist(err) {
			s.logger.Warn("failed to read ban file", "path", s.banFile, "error", err)
		}
		s.reg.ActiveBans.Store(int64(len(s.applied)))
		return
	}

	if res.Rejected > s.lastRejected {
		s.reg.BansRejected.Add(uint64(res.Rejected - s.lastRejected))
	}
	s.lastRejected = res.Rejected

	for _, addr := range res.Addrs {
		key := addr.String()
		if expiry, ok := s.applied[key]; ok && now.Before(expiry) {
			continue
		}
		callCtx, callCancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.enf.ApplyBan(callCtx, addr, s.ttl)
		callCancel()
		if err != nil {
			s.reg.EnforcementErrors.Add(1)
			s.logger.Error("failed to apply ban", "ip", key, "error", err)
			continue
		}
		s.applied[key] = now.Add(s.ttl)
		s.reg.BansApplied.Add(1)
	}

	s.reg.ActiveBans.Store(int64(len(s.applied)))
	s.reg.LastSyncUnix.Store(now.Unix())
}

func main() {
	banFile := flag.String("ban-file", "sentinel/banned_ips.txt", "Path to Sentinel banned IPs file")
	mode := flag.String("mode", "dry-run", "Enforcement mode: dry-run or nftables")
	nftTable := flag.String("nft-table", "sentinel", "nftables inet table name")
	nftSet := flag.String("nft-set", "banned_v4", "nftables IPv4 set name")
	nftSetV6 := flag.String("nft-set-v6", "banned_v6", "nftables IPv6 set name")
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
		enf, err = enforcer.NewNftablesEnforcer(*nftTable, *nftSet, *nftSetV6, nil, logger)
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
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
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

	syncer := newBanSyncer(*banFile, *ttl, enf, reg, logger)
	syncer.Sync(ctx)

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
			syncer.Sync(ctx)
		}
	}
}
