package master

import (
	"context"
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"ww-game-panel/internal/config"
	"ww-game-panel/internal/netops"
)

func TestWatchdogStateMachineRecoveryAlertAndHysteresis(t *testing.T) {
	dir := t.TempDir()
	st, _, _ := config.LoadOrInit(dir, "master")
	var dMu, qMu, sMu sync.Mutex
	wd := NewWatchdog(st, NewNodeClientPool(), &dMu, &qMu, &sMu, dir, dir)

	cfg := config.WatchdogConfig{
		Enabled: true, LossWarnPct: 10, LossCritPct: 80, RTTWarnMs: 150, FailThreshold: 2, RestartCooldown: 120,
	}
	now := time.Now()

	s1, a1, _, _ := wd.evaluateProbeSample(netops.PingResult{LossPct: 100, AvgRTT: 9999}, cfg, now)
	if s1 != "DEGRADED" || a1 != "" {
		t.Fatalf("sample 1: got state=%s action=%s", s1, a1)
	}
	s2, a2, _, _ := wd.evaluateProbeSample(netops.PingResult{LossPct: 100, AvgRTT: 9999}, cfg, now.Add(15*time.Second))
	if s2 != "DOWN" || a2 != "restart" {
		t.Fatalf("sample 2: expected DOWN+restart, got state=%s action=%s", s2, a2)
	}
	s3, _, al3, _ := wd.evaluateProbeSample(netops.PingResult{LossPct: 0, AvgRTT: 35}, cfg, now.Add(30*time.Second))
	if s3 != "OK" || al3 != "" {
		t.Fatalf("recovery sample 1: expected OK without premature alert, got state=%s alert=%s", s3, al3)
	}
	s4, _, al4, _ := wd.evaluateProbeSample(netops.PingResult{LossPct: 0, AvgRTT: 32}, cfg, now.Add(45*time.Second))
	if s4 != "OK" || al4 != "TUN_RECOVER" {
		t.Fatalf("recovery sample 2: expected OK + TUN_RECOVER, got state=%s alert=%s", s4, al4)
	}

	// Dynamic restartCycles window must allow AutoFallback even when RestartCooldown is 600s (>10m)!
	cfgSlow := config.WatchdogConfig{
		Enabled: true, AutoFallback: true, LossWarnPct: 10, LossCritPct: 80, RTTWarnMs: 150, FailThreshold: 1, RestartCooldown: 600,
	}
	t0 := now.Add(10 * time.Minute)
	_, act1, _, _ := wd.evaluateProbeSample(netops.PingResult{LossPct: 100, AvgRTT: 9999}, cfgSlow, t0)
	_, act2, _, _ := wd.evaluateProbeSample(netops.PingResult{LossPct: 100, AvgRTT: 9999}, cfgSlow, t0.Add(620*time.Second))
	if act1 != "restart" || act2 != "fallback" {
		t.Fatalf("expected restart then fallback with 600s cooldown, got act1=%q act2=%q", act1, act2)
	}
}

func TestQuotaTickEnforcesByteQuotaAndDefersExpiryDuringShutdown(t *testing.T) {
	dir := t.TempDir()
	st, _, err := config.LoadOrInit(dir, "master")
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	oneGB := uint64(1024 * 1024 * 1024)

	_ = st.Update(func(s *config.State) error {
		s.Tunnel.Deployed = false
		s.Peers = []config.Peer{
			{
				ID: "p-over", Name: "over_quota", IP: "10.100.0.2",
				PublicKey: key, Enabled: true, LimitGB: 1.0,
				TotalRX: oneGB, TotalTX: 100,
			},
			{
				ID: "p-exp", Name: "past_expiry", IP: "10.100.0.3",
				PublicKey: key, Enabled: true,
				ExpiresAt: time.Now().Add(-10 * time.Second).Unix(),
			},
		}
		return nil
	})

	var dMu, qMu, sMu sync.Mutex
	wd := NewWatchdog(st, NewNodeClientPool(), &dMu, &qMu, &sMu, dir, dir)

	// 1. Shutdown tick (skipKernelSync=true) MUST NOT disable peers without wg0 sync!
	wd.runQuotaTick(true, true)
	snapMid := st.Snapshot()
	if !snapMid.Peers[0].Enabled || !snapMid.Peers[1].Enabled {
		t.Fatalf("skipKernelSync=true must defer disabling peers until wg0 can be synced, got %+v", snapMid.Peers)
	}

	// 2. Normal tick (skipKernelSync=false) disables both peers cleanly
	wd.runQuotaTick(true, false)
	snap := st.Snapshot()
	if snap.Peers[0].Enabled || snap.Peers[0].DisabledReason != "quota_exceeded" || snap.Peers[0].DisabledAt == 0 {
		t.Fatalf("expected p-over disabled with quota_exceeded & DisabledAt, got %+v", snap.Peers[0])
	}
	if snap.Peers[1].Enabled || snap.Peers[1].DisabledReason != "expired" || snap.Peers[1].DisabledAt == 0 {
		t.Fatalf("expected p-exp disabled with expired & DisabledAt, got %+v", snap.Peers[1])
	}
}

func TestSendAlertAsyncConcurrentWithWaitNoRace(t *testing.T) {
	dir := t.TempDir()
	st, _, _ := config.LoadOrInit(dir, "master")
	var dMu, qMu, sMu sync.Mutex
	wd := NewWatchdog(st, NewNodeClientPool(), &dMu, &qMu, &sMu, dir, dir)
	ctx, cancel := context.WithCancel(context.Background())
	wd.Start(ctx)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			wd.SendAlertAsync("TEST", "msg", 0)
		}
	}()
	cancel()
	wd.Wait()
	wg.Wait()

	// Concurrent Pause/Resume CAS test: pauseRefs must never underflow or get stuck!
	var pwg sync.WaitGroup
	for i := 0; i < 8; i++ {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			for j := 0; j < 50; j++ {
				wd.Pause()
				wd.Resume()
			}
		}()
	}
	pwg.Wait()
	if wd.isPaused() {
		t.Fatal("watchdog remained paused after balanced concurrent Pause/Resume calls")
	}
}
